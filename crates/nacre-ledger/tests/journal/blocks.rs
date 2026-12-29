//! Signed payments, awards, seal escrow and replacement filings.
use std::collections::BTreeMap;

use crate::fixture_table::parameters;
use nacre_codec::{
    Decode, Encode, Error, Hash, HashContext, ListProof, Reader, VarU64, h, merkle_root,
};
use nacre_crypto::{HybridSecretKey, Net, SigningPurpose};
use nacre_ledger::*;
use nacre_rewards::BLOCK_PAY;
use nacre_rules::{
    admission::{
        CommitmentCore, EnrollmentContext, LiveRegistrations, RegistrationCandidate,
        RegistrationParameters, RegistrationStart,
    },
    trials::TrialParameters,
};

const A: Hash = *include_bytes!("../fixtures/authority/a-account.bin");
const B: Hash = *include_bytes!("../fixtures/authority/b-account.bin");
const C: Hash = *include_bytes!("../fixtures/authority/c-account.bin");
const Z: Hash = [0; 32];
const BASE: Hash = [33; 32];
const P: Hash = [31; 32];

fn net() -> Net {
    Net::new(1, 0).unwrap()
}
fn key(seed: u8) -> HybridSecretKey {
    HybridSecretKey::from_seeds(&[seed; 32], &[seed + 1; 32]).unwrap()
}
fn sign(seed: u8, purpose: SigningPurpose, core: &[u8]) -> Proof {
    let ctx = SigningContext::from_core(net(), purpose, purpose.signer_role(), core).unwrap();
    Proof::new(vec![key(seed).sign(ctx.message()).unwrap()]).unwrap()
}
fn master(seed: u8, purpose: SigningPurpose, core: &[u8]) -> AuthorityContent {
    AuthorityContent {
        signer: Signer::Master,
        initial: None,
        proof: sign(seed, purpose, core),
    }
}
fn snapshot(height: u64, improvements: u64, a: u128, b: u128) -> SettledLedger {
    let mut ledger = Ledger::new();
    for (account, balance, seed) in [(A, a, 1), (B, b, 3), (C, 0, 5)] {
        let mut body = Account::with_balance(balance);
        body.auth = Some(AuthRule::Single(Box::new(key(seed).public_key().unwrap())));
        ledger
            .insert(
                LedgerKey::Account(account),
                LedgerLeaf::Account(Box::new(body)),
            )
            .unwrap();
    }
    let state = SettlementState {
        ledger: ledger.root(),
        minimum: 1,
        supply: a + b,
        epoch_supply: 0,
        tail: false,
        base_rate: 1,
        upgrade: Z,
    };
    SettledLedger::from_state(height, improvements, state, ledger).unwrap()
}

fn attempt(start: u64) -> TrainingAttempt {
    TrainingAttempt {
        net: net(),
        anchor: P,
        start,
        trial: 0,
    }
}
fn block(start: u64) -> BlockContext {
    BlockContext {
        net: net(),
        genesis: Z,
        parent: P,
        pool: BASE,
        kind: BlockKind::Ordinary(attempt(start)),
    }
}
fn begin(parent: &SettledLedger, start: u64) -> HeightJournal<'_> {
    parent.begin_height(&parameters(&[]), block(start)).unwrap()
}
fn closing(accepted: &[AcceptedAward]) -> HeightClose<'_> {
    HeightClose {
        accepted,
        gain: accepted.iter().map(|a| a.gain).sum(),
        model: Z,
        minimum: 1,
        upgrade: Z,
        producer: B,
    }
}

fn template(
    parent: &SettledLedger,
    j: &HeightJournal<'_>,
    input: HeightClose<'_>,
    pairs: u32,
) -> ScoreTemplate {
    let roots = j.transaction_roots();
    ScoreTemplate {
        version: 6,
        network: 1,
        fork: 0,
        genesis: Z,
        height: j.height(),
        parent: P,
        time_ms: 1,
        work: 1,
        producer: input.producer,
        rules: Z,
        parameters: parameters(&[]).hash(),
        pool: BASE,
        guards: Z,
        model: input.model,
        state: j.preview_state(input).unwrap().hash(),
        tx_count: roots.count,
        tx_root: roots.transactions,
        witness_root: roots.witnesses,
        receipt_root: roots.receipts,
        item_count: 1544 * u64::from(pairs),
        item_root: merkle_root(&[] as &[Hash]),
        gain: input.gain,
        last_target: 17180,
        improvements: parent.improvements() + u64::from(!input.accepted.is_empty()),
        package_bytes: 7,
        part_root: [0; 32],
        body_id: [88; 32],
        bond: j.score_bond(input.producer).unwrap(),
    }
}
const GRANT: Hash = [12; 32];

fn with_mining(parent: SettledLedger, limit: u128) -> SettledLedger {
    let mut ledger = parent.ledger().clone();
    ledger
        .open_mining_grant(
            B,
            GRANT,
            &key(13).public_key().unwrap(),
            limit,
            parameters(&[]).authority_policy().deposit_rate,
        )
        .unwrap();
    let mut state = parent.state().clone();
    state.ledger = ledger.root();
    SettledLedger::from_state(parent.height(), parent.improvements(), state, ledger).unwrap()
}

fn proof(parent: &SettledLedger, post: &Ledger, t: &ScoreTemplate) -> ScoreAttestation {
    let core = t.encode_to_vec();
    let purpose = SigningPurpose::ScoreAttest;
    let message = nacre_crypto::SigningMessage::from_digest(
        net(),
        purpose,
        &purpose.hash_unsigned_core(&[core.as_slice(), GRANT.as_slice()].concat()),
    );
    let authority = [
        GRANT.to_vec(),
        key(13).sign(&message).unwrap().to_nbe().unwrap(),
    ]
    .concat();
    verify_mining_score(
        parent.ledger(),
        post,
        net(),
        &core,
        &authority,
        parameters(&[]).authority_policy(),
    )
    .unwrap()
}
pub(super) fn close(parent: &SettledLedger, j: HeightJournal<'_>) -> ClosedHeight {
    let input = closing(&[]);
    let header = template(parent, &j, input, 0);
    j.close(input, &header, None, 0).unwrap()
}

fn credit(ledger: &Ledger, unlock: u64, account: Hash) -> u128 {
    let key = LedgerKey::ImmatureCredit { unlock, account };
    let due = key.due_key(unlock).unwrap();
    match ledger.get(&key).unwrap() {
        Some(LedgerLeaf::ImmatureCredit(c)) => {
            assert_eq!(
                ledger.get(&due).unwrap(),
                Some(LedgerLeaf::Due(DueEvent::Mature {
                    amount: c.amount,
                    recipient: account
                }))
            );
            c.amount
        }
        None => {
            assert_eq!(ledger.get(&due).unwrap(), None);
            0
        }
        _ => panic!(),
    }
}

fn transfer_core(height: u64, nonce: u64, action: &[u8], limit: u64, tip: u128) -> Vec<u8> {
    let mut core = vec![1, 0, 1, 0, 0, 0, 0, 0, 0, 0];
    A.encode(&mut core);
    0u16.encode(&mut core);
    nonce.encode(&mut core);
    core.extend([0, 0]);
    1u128.encode(&mut core);
    tip.encode(&mut core);
    limit.encode(&mut core);
    height.encode(&mut core);
    core.extend([0, 1]);
    core.extend(action);
    core.push(0);
    core
}

fn include(
    j: &mut HeightJournal<'_>,
    nonce: u64,
    action: &[u8],
    limit: u64,
    tip: u128,
) -> Result<TransactionAuthority, SettlementError> {
    let core = transfer_core(j.height(), nonce, action, limit, tip);
    let sender_proof = sign(1, SigningPurpose::Tx, &core);
    j.include_transaction(&TransactionRequest {
        net: net(),
        core: &core,
        sender_proof: &sender_proof,
        payer_proof: None,
        base_rate: 1,
    })
}

fn payment(j: &mut HeightJournal<'_>, nonce: u64) {
    let mut action = vec![0];
    C.encode(&mut action);
    Z.encode(&mut action);
    100u128.encode(&mut action);
    let tx = include(j, nonce, &action, 400000, 11).unwrap();
    assert_eq!(tx.intrinsic(), 58024);
    // ceil(1 x 400000 / 1000000) + 11: one ceiling over the whole limit.
    assert_eq!(tx.fee_reserve(), 12);
    j.apply_transaction_effects(346128, |ledger, _, _| {
        let mut a = ledger.account(A)?.unwrap();
        let mut c = ledger.account(C)?.unwrap();
        a.balance -= 100;
        c.balance += 100;
        ledger.update_account(A, a)?;
        ledger.update_account(C, c)
    })
    .unwrap();
    assert!(j.finish_work(346127).is_err());
    j.finish_work(346128).unwrap();
    assert!(j.finish_work(346128).is_err());
}

#[test]
fn block_pay_and_fee_tips_mature_and_adjust_rate_once() {
    let parent = snapshot(100, 1, 2_000_000, 20_000_000);
    let mut j = begin(&parent, 101);
    payment(&mut j, 0);
    assert_eq!(j.subsidy(), 0);
    assert_eq!(j.score_bond(B).unwrap(), 0);
    let input = closing(&[]);
    assert!(
        j.preview_state(HeightClose {
            minimum: 0,
            ..input
        })
        .is_err()
    );
    let mut bad = template(&parent, &j, input, 0);
    bad.receipt_root = Z;
    assert!(j.clone().close(input, &bad, None, 0).is_err());
    let closed = close(&parent, j);
    assert_eq!((closed.burned, closed.tips, closed.subsidy), (1, 11, 0));
    assert_eq!(closed.receipts[0].encode_to_vec().len(), 77);
    assert_eq!(closed.settled.improvements(), 1);
    assert_eq!(closed.settled.state().supply, 22_000_000 - 1 + BLOCK_PAY);
    let l = closed.settled.ledger();
    // Reserve 12, charge 12, return 0.
    assert_eq!(l.spendable(A).unwrap(), 2_000_000 - 12 - 100);
    assert_eq!(l.spendable(C).unwrap(), 100);
    assert_eq!(credit(l, 201, B), BLOCK_PAY + 11);
    assert_eq!(
        l.get(&LedgerKey::BlockFact { height: 101 }).unwrap(),
        Some(LedgerLeaf::BlockFact(BlockFact { model: Z, gain: 0 }))
    );
    let mut state = closed.settled.state().clone();
    assert_eq!(state.encode_to_vec().len(), 131);
    assert_eq!(
        SettlementState::decode_exact(&state.encode_to_vec()).unwrap(),
        state
    );
    state.base_rate = 80;
    let before = SettledLedger::from_state(200, 1, state, l.clone()).unwrap();
    let j = begin(&before, 201);
    assert_eq!(j.ledger().spendable(B).unwrap(), 20_000_011 + BLOCK_PAY);
    assert_eq!(credit(j.ledger(), 201, B), 0);
    let empty = close(&before, j);
    assert_eq!(empty.settled.state().base_rate, 70);
    assert_eq!(
        empty.settled.state().supply,
        closed.settled.state().supply + BLOCK_PAY
    );
    assert_eq!(empty.settled.improvements(), 1);
}

fn checked_award(
    j: &HeightJournal<'_>,
    a: TrainingAttempt,
    seed: u8,
    author: Hash,
    gain: u64,
) -> (AcceptedAward, VerifiedCommitment) {
    let core = commitment_core(a, author);
    let auth = master(seed, SigningPurpose::CommitSign, &core);
    let verified = verify_commitment(
        j.effective_parent(),
        a,
        &core,
        &auth,
        None,
        parameters(&[]).authority_policy(),
    )
    .unwrap();
    assert_eq!(verified.fee(), 0);
    (
        AcceptedAward {
            commit: verified.id(),
            author,
            gain,
            bounty: None,
        },
        verified,
    )
}

fn commitment_core(a: TrainingAttempt, author: Hash) -> Vec<u8> {
    let fee = parameters(&[])
        .commitment
        .fee(a.start, a.trial, 1, false)
        .unwrap();
    CommitmentCore {
        context: nacre_rules::trials::TrainingContext {
            net: (1, 0),
            anchor: a.anchor,
            start: a.start,
            trial: a.trial,
        },
        rules: Z,
        pool: BASE,
        author,
        payer: author,
        hidden: Z,
        bounty: None,
        expected: None,
        declaration: &[],
        fee,
        stamp: 0,
    }
    .wire()
}

pub(super) fn enroll_one_use(
    j: &mut HeightJournal<'_>,
    a: TrainingAttempt,
    raw: &[u8],
    auth: &AuthorityContent,
) -> VerifiedCommitment {
    let core = CommitmentCore::decode_prefix::<Error>(&mut Reader::new(raw), |reader| {
        reader.take(reader.remaining() - 24)?;
        Ok(())
    })
    .unwrap();
    let policy = parameters(&[]).authority_policy();
    let verified = verify_commitment(j.effective_parent(), a, raw, auth, None, policy).unwrap();
    let mut signed = raw.to_vec();
    signed.extend(auth.to_nbe(policy.caps).unwrap());
    signed.push(0);
    let (_, mut enrolled) = j
        .enroll_training(
            RegistrationParameters {
                stamp_bits: 0, // A fixture exercising the registration debit.
                ..RegistrationParameters::default()
            },
            EnrollmentContext {
                height: j.height(),
                last_transition: 0,
                starts: &BTreeMap::from([(
                    a.start,
                    RegistrationStart {
                        context: core.context,
                        heights: TrialParameters::default().opening(a.start).unwrap(),
                        frozen: Default::default(),
                    },
                )]),
            },
            &[RegistrationCandidate {
                signed: &signed,
                core,
                uses: 1,
                structural: false,
            }],
            &LiveRegistrations::default(),
            |_, _| Ok(Some(verified.clone())),
        )
        .unwrap();
    enrolled.remove(&verified.id()).unwrap()
}

fn signed_reveal(seed: u8, c: &VerifiedCommitment) -> (Vec<u8>, AuthorityContent) {
    let a = c.attempt();
    let core = nacre_rules::trials::RevealCore {
        context: nacre_rules::trials::TrainingContext {
            net: (1, 0),
            anchor: a.anchor,
            start: a.start,
            trial: a.trial,
        },
        commit: c.id(),
        author: c.author(),
        draw: Z,
        salt: Z,
        payload: Z,
        length: 1,
        signals: 0,
    }
    .wire();
    let authority = master(seed, SigningPurpose::RevealSign, &core);
    (core, authority)
}

fn reveal(j: &mut HeightJournal<'_>, seed: u8, c: &VerifiedCommitment) {
    let (core, authority) = signed_reveal(seed, c);
    j.verify_enrolled_opening(c, &core, &authority).unwrap();
    assert!(j.verify_enrolled_opening(c, &core, &authority).is_err());
}

#[test]
fn improvement_splits_awards_and_locks_exact_exposure_after_tx() {
    let parent = with_mining(snapshot(107, 1, 10_000_000, 70_000_000), 60_000_000);
    let a = attempt(91);
    let context = BlockContext {
        kind: BlockKind::Improvement {
            attempt: a,
            start_root: parent.ledger().root(),
        },
        ..block(91)
    };
    let mut j = parent.begin_height(&parameters(&[]), context).unwrap();
    let (first, ca) = checked_award(&j, a, 1, A, 6000);
    let (second, cc) = checked_award(&j, a, 5, C, 18000);
    let awards = [first, second];
    assert!(j.preview_state(closing(&awards)).is_err());
    reveal(&mut j, 1, &ca);
    reveal(&mut j, 5, &cc);
    assert!(j.preview_state(closing(&[second, first])).is_err());
    payment(&mut j, 0);
    let input = closing(&awards);
    let mut header = template(&parent, &j, input, 2);
    header.state = j
        .preview_state_with_mining(input, Some(GRANT))
        .unwrap()
        .hash();
    assert_eq!(header.bond, 2 * (BLOCK_PAY + 771604 + 11));
    let signed = proof(&parent, j.ledger(), &header);
    let mut changed = header.clone();
    changed.body_id[0] ^= 1;
    assert!(j.clone().close(input, &changed, Some(&signed), 0).is_err());
    assert!(j.clone().close(input, &header, None, 0).is_err());
    let mut waived = header.clone();
    waived.bond = 0;
    assert!(j.clone().close(input, &waived, Some(&signed), 0).is_err());
    let mut stale = j.clone();
    stale.burn_spendable(A, 1).unwrap();
    assert!(stale.close(input, &header, Some(&signed), 0).is_err());
    let closed = j.close(input, &header, Some(&signed), 0).unwrap();
    let earnings: Vec<_> = closed
        .wallet_events
        .iter()
        .filter(|event| event.kind.earning())
        .map(|event| {
            (
                event.kind,
                event.id,
                event.account,
                event.amount,
                event.unlock,
            )
        })
        .collect();
    use nacre_ledger::WalletKind;
    assert_eq!(
        earnings,
        [
            (
                WalletKind::Author,
                Some(first.commit),
                A,
                168_789,
                Some(208)
            ),
            (
                WalletKind::Author,
                Some(second.commit),
                C,
                506_365,
                Some(208)
            ),
            (WalletKind::BlockPay, None, B, BLOCK_PAY, Some(208)),
            (WalletKind::ProducerCut, None, B, 96_450, Some(208)),
            (WalletKind::Tips, None, B, 11, Some(208)),
        ]
    );
    assert_eq!(closed.payouts, [168_789, 506_365]);
    assert_eq!(
        (closed.tips, closed.burned, closed.subsidy),
        // One ceiling per bill: 346128 work at B = 1 burns one unit.
        (11, 1, 771604)
    );
    assert_eq!(closed.settled.improvements(), 2);
    let l = closed.settled.ledger();
    assert_eq!(credit(l, 208, A), 168_789);
    assert_eq!(credit(l, 208, C), 506_365);
    assert_eq!(credit(l, 208, B), 96_461 + BLOCK_PAY);
    assert_eq!(l.mining_grant(B).unwrap().unwrap().locked, header.bond);
    assert_eq!(
        l.spendable(B).unwrap(),
        parent.ledger().spendable(B).unwrap()
    );
    assert_eq!(
        l.outstanding().unwrap(),
        80_000_000 - 1 + 771604 + BLOCK_PAY
    );
    let before =
        SettledLedger::from_state(132, 2, closed.settled.state().clone(), l.clone()).unwrap();
    let released = begin(&before, 133);
    assert_eq!(
        released.ledger().mining_grant(B).unwrap().unwrap().free,
        60_000_000
    );
    assert_eq!(
        released.ledger().mining_grant(B).unwrap().unwrap().locked,
        0
    );
    assert_eq!(credit(released.ledger(), 208, B), 96_461 + BLOCK_PAY);
}

#[test]
fn closing_proposal_storage_cannot_fund_the_score_bond() {
    use nacre_codec::{BoundedString, SortedSet};
    use nacre_rules::{Proposal, ProposalKind};

    let parent = with_mining(snapshot(10_079, 1, 50_000_000_000, 70_000_000), 60_000_000);
    let mut ledger = parent.ledger().clone();
    let mut proposer = ledger.account(B).unwrap().unwrap();
    let proposal = Proposal {
        kind: ProposalKind::Rules,
        title: BoundedString::new("expiry".into()).unwrap(),
        spec: [1; 32],
        base: [2; 32],
        successor: [3; 32],
        artifact: None,
        roots: SortedSet::new(vec![[1; 32], [3; 32]]).unwrap(),
        bit: 1,
        start: 6049,
        timeout: 10081,
        activation_delay: 1,
    };
    let id = proposal.hash();
    let mut entry = ProposalEntry::new(B, 1000, proposal).unwrap();
    entry.principal = 0;
    let deposit = entry.deposit;
    proposer.balance -= deposit;
    proposer.locked_deposit += deposit;
    ledger.update_account(B, proposer).unwrap();
    ledger.write_proposal(entry, false).unwrap();
    let state = SettlementState {
        ledger: ledger.root(),
        ..parent.state().clone()
    };
    let a = attempt(10_063);
    let before = SettledLedger::from_state(a.start - 1, 1, state, ledger).unwrap();
    let core = commitment_core(a, B);
    let auth = master(3, SigningPurpose::CommitSign, &core);
    let mut registration = begin(&before, a.start);
    let commitment = enroll_one_use(&mut registration, a, &core, &auth);
    let mut parent = close(&before, registration).settled;
    while parent.height() < 10_079 {
        parent = close(&parent, begin(&parent, a.start)).settled;
    }
    let mut journal = parent
        .begin_height(
            &parameters(&[]),
            BlockContext {
                kind: BlockKind::Improvement {
                    attempt: a,
                    start_root: commitment.start_root(),
                },
                ..block(a.start)
            },
        )
        .unwrap();
    let award = AcceptedAward {
        commit: commitment.id(),
        author: B,
        gain: 17180,
        bounty: None,
    };
    reveal(&mut journal, 3, &commitment);
    payment(&mut journal, 0);
    let required = journal.score_bond(B).unwrap();
    assert!(required > 0);
    let balance = journal.ledger().spendable(B).unwrap();
    let post_tx = journal.ledger().root();
    journal.defer_proposal_release(id);
    assert_eq!(journal.score_bond(B).unwrap(), required);
    assert_eq!(journal.ledger().root(), post_tx);
    assert_eq!(journal.ledger().spendable(B).unwrap(), balance);

    let input = closing(std::slice::from_ref(&award));
    let mut header = template(&parent, &journal, input, 1);
    header.state = journal
        .preview_state_with_mining(input, Some(GRANT))
        .unwrap()
        .hash();
    let signed = proof(&parent, journal.ledger(), &header);
    let closed = journal.close(input, &header, Some(&signed), 0).unwrap();
    let ledger = closed.settled.ledger();
    assert_eq!(ledger.mining_grant(B).unwrap().unwrap().locked, required);
    assert_eq!(ledger.spendable(B).unwrap(), balance + deposit);
    assert_eq!(ledger.proposal(id).unwrap(), None);
    assert_eq!(
        closed.wallet_events.iter().find(|row| row.id == Some(id)),
        Some(&WalletEvent {
            id: Some(id),
            kind: WalletKind::DepositReturn,
            account: B,
            asset: Z,
            amount: deposit,
            unlock: None,
        })
    );
}

#[test]
fn retiring_proposal_funds_next_transfer_and_records_storage_return() {
    use nacre_codec::{BoundedString, SortedSet};
    use nacre_rules::{Proposal, ProposalKind};

    let height = 10081;
    let parent = snapshot(height - 1, 1, 50_000_000_000, 0);
    let mut ledger = parent.ledger().clone();
    let mut account = ledger.account(A).unwrap().unwrap();
    let proposal = Proposal {
        kind: ProposalKind::Rules,
        title: BoundedString::new("No votes".into()).unwrap(),
        spec: [1; 32],
        base: [2; 32],
        successor: [3; 32],
        artifact: None,
        roots: SortedSet::new(vec![[1; 32], [3; 32]]).unwrap(),
        bit: 0,
        start: 6049,
        timeout: height,
        activation_delay: 1,
    };
    let entry = ProposalEntry::new(A, 1000, proposal.clone()).unwrap();
    let id = proposal.hash();
    let deposit = entry.deposit;
    account.balance -= entry.principal + deposit;
    account.locked_deposit += deposit;
    let spendable = account.balance;
    ledger.update_account(A, account).unwrap();
    ledger.write_proposal(entry, false).unwrap();
    ledger.schedule_proposal(id, height, false).unwrap();
    let state = SettlementState {
        ledger: ledger.root(),
        ..parent.state().clone()
    };
    let parent = SettledLedger::from_state(height - 1, 1, state, ledger).unwrap();
    let policy = parameters(&[]).authority_policy();
    let limit = 400_000;
    let mut action = vec![0];
    C.encode(&mut action);
    Z.encode(&mut action);
    // The one-ceiling reserve at B = 1 leaves one unit too few before release.
    let reserve = nacre_rewards::base_fee(1, limit).unwrap();
    (spendable - reserve + 1).encode(&mut action);
    let core = transfer_core(height, 0, &action, limit, 0);
    let tx = UnsignedTx::read(&core, policy).unwrap();
    let (unreleased, _) = parent.transaction_opening().unwrap();
    assert!(tx.quote(&unreleased, net(), height, 1, policy).is_err());
    let (opening, next) = parent
        .transaction_opening_with_upgrades(None, &[id])
        .unwrap();
    assert_eq!(next, height);
    assert_eq!(
        tx.quote(&opening, net(), next, 1, policy).unwrap().reserve,
        reserve
    );
    let mut journal = parent
        .begin_height_with_upgrades(&parameters(&[]), block(height), None, &[id])
        .unwrap();
    assert_eq!(opening.root(), journal.ledger().root());
    include(&mut journal, 0, &action, limit, 0).unwrap();
    journal.execute_actions().unwrap();
    let closed = close(&parent, journal);
    assert_eq!(closed.receipts[0].outcome, Outcome::Success);
    assert_eq!(closed.settled.ledger().proposal(id).unwrap(), None);
    let returned = WalletEvent {
        id: Some(id),
        kind: WalletKind::DepositReturn,
        account: A,
        asset: Z,
        amount: deposit,
        unlock: None,
    };
    assert_eq!(
        closed
            .wallet_events
            .iter()
            .filter(|row| row.id == Some(id))
            .collect::<Vec<_>>(),
        [&returned]
    );

    // A paid winner releases the same storage at activation.
    let paid = parent
        .begin_height(&parameters(&[]), block(height))
        .unwrap();
    let paid = close(&parent, paid).settled;
    let activated = paid
        .begin_height_with_upgrades(
            &parameters(&[]),
            BlockContext {
                kind: BlockKind::Activation { migration: false },
                ..block(height + 1)
            },
            Some(id),
            &[],
        )
        .unwrap();
    assert_eq!(
        activated.ledger().spendable(A).unwrap(),
        spendable + deposit
    );
    assert_eq!(
        close(&paid, activated)
            .wallet_events
            .iter()
            .filter(|row| row.id == Some(id))
            .collect::<Vec<_>>(),
        [&returned]
    );
}

#[test]
fn proposal_closing_matches_reference_roots() {
    use nacre_codec::{BoundedString, SortedSet};
    use nacre_rules::{Proposal, ProposalKind};
    let owner = [3; 32];
    let mut ledger = Ledger::new();
    let mut account = Account::with_balance(50_000_000_000);
    let mut ids = Vec::new();
    for (bit, (title, timeout)) in [
        ("paid timeout", 10081),
        ("winner", 12097),
        ("paid loser", 12097),
        ("unpaid loser", 12097),
    ]
    .into_iter()
    .enumerate()
    {
        let proposal = Proposal {
            kind: ProposalKind::Rules,
            title: BoundedString::new(title.into()).unwrap(),
            spec: [1; 32],
            base: [2; 32],
            successor: [3; 32],
            artifact: None,
            roots: SortedSet::new(vec![[1; 32], [3; 32]]).unwrap(),
            bit: bit as u8,
            start: 8065,
            timeout,
            activation_delay: 1,
        };
        let id = proposal.hash();
        let mut entry = ProposalEntry::new(owner, 1000, proposal).unwrap();
        if matches!(bit, 0 | 2) {
            entry.principal = 0;
        }
        account.balance -= entry.deposit + entry.principal;
        account.locked_deposit += entry.deposit;
        ledger.write_proposal(entry, false).unwrap();
        ids.push(id);
    }
    ledger
        .insert(
            LedgerKey::Account(owner),
            LedgerLeaf::Account(Box::new(account)),
        )
        .unwrap();
    let value = SettlementState {
        ledger: ledger.root(),
        minimum: 1,
        supply: 50_000_000_000,
        epoch_supply: 0,
        tail: false,
        base_rate: 1,
        upgrade: Z,
    };
    let parent = SettledLedger::from_state(10079, 0, value, ledger).unwrap();
    let expected: Vec<_> =
        include_str!("../../../../reference/py/tests/fixtures/upgrade-closing.txt")
            .lines()
            .collect();
    let check = |ledger: &Ledger, expected: &str| {
        let digest: String = ledger
            .root()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        let account = ledger.account(owner).unwrap().unwrap();
        assert_eq!(
            format!("{digest} {} {}", account.balance, account.locked_deposit),
            expected
        );
    };
    check(parent.ledger(), expected[0]);
    for (winning, close_index, paid) in [(false, 1, 2), (true, 3, 4)] {
        let mut journal = begin(&parent, 10080);
        journal.defer_proposal_release(ids[0]);
        if winning {
            journal.defer_proposal_closing([
                ProposalClose::Schedule {
                    id: ids[1],
                    refund: true,
                },
                ProposalClose::Release(ids[2]),
                ProposalClose::Schedule {
                    id: ids[3],
                    refund: true,
                },
            ]);
        }
        check(journal.ledger(), expected[0]);
        let input = HeightClose {
            producer: owner,
            ..closing(&[])
        };
        let header = template(&parent, &journal, input, 0);
        let closed = journal.close(input, &header, None, 0).unwrap().settled;
        check(closed.ledger(), expected[close_index]);
        let retiring: &[_] = if winning { &ids[3..] } else { &[] };
        let journal = closed
            .begin_height_with_upgrades(&parameters(&[]), block(10081), None, retiring)
            .unwrap();
        check(journal.ledger(), expected[paid]);
    }
}

#[test]
fn migration_has_block_pay_and_no_improvement_award() {
    for balance in [0, 2 * BLOCK_PAY - 1, 2 * BLOCK_PAY] {
        let parent = snapshot(100, 1, 0, balance);
        let mut j = parent
            .begin_height(
                &parameters(&[]),
                BlockContext {
                    kind: BlockKind::Activation { migration: true },
                    ..block(101)
                },
            )
            .unwrap();
        if balance == 2 * BLOCK_PAY {
            j.burn_spendable(B, 1).unwrap();
        }
        let input = closing(&[]);
        let mut header = template(&parent, &j, input, 1);
        assert_eq!(header.bond, 2 * BLOCK_PAY);
        header.bond = 0;
        let closed = j.close(input, &header, None, 0).unwrap();
        assert_eq!(closed.bond, 0);
        assert_eq!(closed.subsidy, 0);
        assert_eq!(closed.settled.improvements(), 1);
        assert!(closed.payouts.is_empty());
        assert_eq!(credit(closed.settled.ledger(), 201, B), BLOCK_PAY);
    }
}

#[test]
fn keyless_migration_checks_liability_even_without_a_grant() {
    let supply = 3u128 << 126;
    let parent = snapshot(302_400_000, 0, supply, 0);
    let params = parameters(&[]);
    let ordinary = block(parent.height() + 1);
    let migration = BlockContext {
        kind: BlockKind::Activation { migration: true },
        ..ordinary
    };
    let mut action = vec![0];
    C.encode(&mut action);
    Z.encode(&mut action);
    100u128.encode(&mut action);
    let last_tip = u128::MAX / 2 - BLOCK_PAY;
    for (block, pairs, tip, valid) in [
        (migration, 1, last_tip, true),
        (migration, 1, last_tip + 1, false),
        (migration, 1, 1u128 << 127, false),
        (ordinary, 0, last_tip + 1, true),
        (ordinary, 0, 1u128 << 127, true),
    ] {
        let mut journal = parent.begin_height(&params, block).unwrap();
        include(&mut journal, 0, &action, 400000, tip).unwrap();
        journal.execute_actions().unwrap();
        assert_eq!(journal.receipts()[0].units, 346128);
        assert_eq!(journal.receipts()[0].outcome, Outcome::Success);
        let input = closing(&[]);
        if valid {
            let mut header = template(&parent, &journal, input, pairs);
            header.bond = 0;
            let result = journal.close(input, &header, None, 0).unwrap();
            assert_eq!(result.bond, 0);
            assert_eq!(
                credit(result.settled.ledger(), result.settled.height() + 100, B),
                BLOCK_PAY + tip
            );
            assert_eq!(result.settled.state().supply, supply - 1 + BLOCK_PAY);
        } else {
            assert_eq!(
                journal.preview_state(input),
                Err(SettlementError::Rewards(nacre_rewards::Error::Arithmetic))
            );
        }
    }
    assert_eq!(parent.ledger().spendable(A).unwrap(), supply);
}

/// ExamDeposit 1_000_000 plus 16_000 opening bytes at deposit rate 1 (B = 1).
const DEPOSIT: u128 = 1_016_000;
fn counted(bytes: &[u8]) -> Vec<u8> {
    let mut out = VarU64(bytes.len() as u64).encode_to_vec();
    out.extend_from_slice(bytes);
    out
}
fn blob(bytes: &[u8]) -> Vec<u8> {
    [vec![1, 0], counted(bytes)].concat()
}

// Opaque synthetic test input. The mock models an already resolved
// tokenizer and checked base index. No fixture material enters a real pool.
fn opening(id: Hash, value: u8) -> Vec<u8> {
    let original = blob(&vec![value; 5600]);
    let provenance = blob(&[1, 0, 0, 1, b'x']);
    let make = |padding: usize| {
        let mut out = vec![57];
        id.encode(&mut out);
        [17u8; 32].encode(&mut out);
        BASE.encode(&mut out);
        out.push(0);
        1u16.encode(&mut out);
        for field in [
            b"test".as_slice(),
            b"test:uri",
            b"rev",
            b"CC0-1.0",
            b"test:license",
        ] {
            out.extend(counted(field));
        }
        let notices = blob(&vec![1; padding]);
        for bytes in [&notices, &provenance, &original] {
            out.extend(h(HashContext::ExamBlob, bytes));
        }
        out.extend(counted(b"verbatim"));
        out.extend(&original);
        out.extend(notices);
        out.extend(&provenance);
        VarU64(2400).encode(&mut out);
        for _ in 0..2400 {
            u32::from(value).encode(&mut out);
        }
        DEPOSIT.encode(&mut out);
        out
    };
    let out = make(16000 + 150 - make(150).len());
    assert_eq!(out.len(), 16000);
    out
}

fn seal(value: u8) -> Vec<u8> {
    let digest = h(HashContext::ExamSeal, &opening(Z, value)[33..]);
    let mut action = vec![56];
    ExamSeal {
        base: BASE,
        kind: 0,
        digest,
        deposit: DEPOSIT,
    }
    .encode(&mut action);
    action
}
struct Checks;
impl ExamChecks for Checks {
    fn duplicate(&self, _: Hash, _: Hash, _: &[u32]) -> Result<bool, Error> {
        Ok(false)
    }
    fn tokenize(&self, text: &str) -> Result<Vec<u32>, Error> {
        Ok(vec![text.as_bytes()[0].into(); 2400])
    }
}

fn post(j: &mut HeightJournal<'_>, nonce: u64, value: u8) -> Hash {
    let tx = include(j, nonce, &seal(value), 500000, 0).unwrap();
    assert_eq!(tx.intrinsic(), 58040);
    assert!(j.finish_work(58040).is_err());
    j.execute_seal().unwrap();
    let receipt = j.receipts().last().unwrap();
    assert_eq!(receipt.outcome, Outcome::Success);
    assert_eq!(receipt.units, 202592);
    assert_eq!(receipt.encode_to_vec().len(), 77);
    tx.id()
}
fn ready(parent: &SettledLedger) -> SettledLedger {
    let mut settled = parent.clone();
    for h in 501..=502 {
        let j = begin(&settled, 501);
        assert_eq!(j.height(), h);
        settled = close(&settled, j).settled;
    }
    settled
}
#[test]
fn seal_cap_eight_is_inclusion_before_fees_and_all_can_open() {
    let initial = snapshot(497, 2, 200_000_000, 0);
    let mut parent = initial.clone();
    let mut ids = Vec::new();
    for h in 498..=499 {
        let mut j = begin(&parent, h);
        for _ in 0..4 {
            let n = ids.len() as u64;
            ids.push(post(&mut j, n, b'A' + n as u8));
        }
        let root = j.ledger().root();
        assert!(include(&mut j, ids.len() as u64, &seal(b'Z'), 500000, 0).is_err());
        assert_eq!(root, j.ledger().root());
        assert_eq!(j.receipts().len(), 4);
        parent = close(&parent, j).settled;
    }
    assert_eq!(parent.ledger().seal_principal().unwrap(), 8 * DEPOSIT);
    assert_eq!(initial.ledger().next_trial_seals(), 0);
    assert_eq!(
        parent.state().supply,
        initial.state().supply - 8 + 2 * BLOCK_PAY
    );

    let mut next = begin(&parent, 500);
    assert_eq!(
        next.ledger().seal(&ids[0]).unwrap().assigned,
        Some((attempt(499), 516))
    );
    assert_eq!(
        next.ledger().seal(&ids[4]).unwrap().assigned,
        Some((attempt(500), 517))
    );
    include(&mut next, 8, &seal(b'Z'), 58040, 0).unwrap();
    next.execute_seal().unwrap();
    assert_eq!(next.receipts()[0].outcome, Outcome::Exhausted(0));
    parent = close(&parent, next).settled;
    parent = close(&parent, begin(&parent, 501)).settled;

    for group in 0..2 {
        let start = 499 + group as u64;
        let mut j = begin(&parent, start + 3);
        let mut opened = Vec::new();
        for (i, &id) in ids.iter().enumerate().skip(group * 4).take(4) {
            let tx = include(
                &mut j,
                9 + i as u64,
                &opening(id, b'A' + i as u8),
                500000,
                0,
            )
            .unwrap();
            assert_eq!(tx.intrinsic(), 312728);
            j.execute_open(&Checks).unwrap();
            let receipt = j.receipts().last().unwrap();
            assert_eq!(receipt.outcome, Outcome::Opened(PostVerdict::Agreement));
            let bytes = receipt.encode_to_vec();
            assert_eq!(bytes.len(), 113);
            assert_eq!(&Receipt::decode_exact(&bytes).unwrap(), receipt);
            for (position, value) in [(34, 3), (76, 2), (77, bytes[77] ^ 1), (109, 2), (112, 2)] {
                let mut malformed = bytes.clone();
                malformed[position] = value;
                assert!(Receipt::decode_exact(&malformed).is_err());
            }
            assert_eq!(&bytes[77..109], &tx.id());
            assert_eq!(&bytes[109..], &[3, 1, 0, 0]);
            opened.push(tx.id());
        }
        assert_eq!(j.exam_openings_at(start), opened);
        let closed = close(&parent, j);
        // Four opens, one ceiling per bill at B = 1.
        assert_eq!((closed.billed_work, closed.burned), (1288960, 4));
        let returns: Vec<_> = closed
            .wallet_events
            .iter()
            .filter(|event| event.kind == nacre_ledger::WalletKind::ExamReturn)
            .map(|event| (event.id.unwrap(), event.account, event.amount, event.unlock))
            .collect();
        assert_eq!(
            returns,
            ids[group * 4..group * 4 + 4]
                .iter()
                .map(|&id| (id, A, DEPOSIT, Some(616 + group as u64)))
                .collect::<Vec<_>>(),
        );
        parent = closed.settled;
    }
    assert_eq!(parent.ledger().seal_principal().unwrap(), 0);
    assert_eq!(credit(parent.ledger(), 616, A), 4 * DEPOSIT);
    assert_eq!(credit(parent.ledger(), 617, A), 4 * DEPOSIT);
    assert_eq!(parent.ledger().holdings().unwrap(), parent.state().supply);
}

#[test]
fn exhausted_duplicate_and_mismatch_have_distinct_escrow_effects() {
    let parent = snapshot(499, 2, 100_000_000, 0);
    let mut j = begin(&parent, 483);
    let one = post(&mut j, 0, b'A');
    let two = post(&mut j, 1, b'B');
    let mut bad = seal(b'Z');
    // No opening bytes beyond ExamDeposit.
    bad[66..82].copy_from_slice(&1_000_000u128.to_le_bytes());
    include(&mut j, 2, &bad, 500000, 0).unwrap();
    j.execute_seal().unwrap();
    assert_eq!(j.receipts()[2].outcome, Outcome::Reverted(0));
    let failure = j.receipts()[2].encode_to_vec();
    assert_eq!(failure.len(), 79);
    assert_eq!(Receipt::decode_exact(&failure).unwrap(), j.receipts()[2]);
    include(&mut j, 3, &seal(b'Z'), 58040, 0).unwrap();
    j.execute_seal().unwrap();
    assert_eq!(j.receipts()[3].outcome, Outcome::Exhausted(0));
    assert_eq!(j.ledger().next_trial_seals(), 2);
    let parent = ready(&close(&parent, j).settled);
    let mut j = begin(&parent, 501);
    include(&mut j, 4, &opening(one, b'A'), 322239, 0).unwrap();
    j.execute_open(&Checks).unwrap();
    assert_eq!(j.receipts()[0].outcome, Outcome::Exhausted(0));
    assert_eq!(j.receipts()[0].units, 322239);
    assert_eq!(j.ledger().seal_principal().unwrap(), 2 * DEPOSIT);
    include(&mut j, 5, &opening(one, b'A'), 322240, 0).unwrap();
    j.execute_open(&Checks).unwrap();
    include(&mut j, 6, &opening(two, b'A'), 500000, 0).unwrap();
    j.execute_open(&Checks).unwrap();
    assert_eq!(j.receipts()[2].outcome, Outcome::Reverted(0));
    assert_eq!(j.ledger().seal_principal().unwrap(), DEPOSIT);
    let mut mismatch = opening(two, b'B');
    mismatch[33] ^= 1;
    include(&mut j, 7, &mismatch, 500000, 0).unwrap();
    j.execute_open(&Checks).unwrap();
    let r = &j.receipts()[3];
    assert_eq!(r.units, 313728);
    assert_eq!(r.outcome, Outcome::Opened(PostVerdict::Mismatch));
    assert_eq!(&r.encode_to_vec()[110..], &[1, 0, 1]);
    let closed = close(&parent, j);
    let fees: u128 = closed
        .receipts
        .iter()
        .map(|r| u128::from(r.units).div_ceil(1_000_000))
        .sum();
    assert_eq!(closed.burned, DEPOSIT + fees);
    assert_eq!(closed.settled.ledger().exam_openings().len(), 1);
    assert_eq!(credit(closed.settled.ledger(), 618, A), DEPOSIT);
    assert_eq!(parent.ledger().seal_principal().unwrap(), 2 * DEPOSIT);
    assert!(parent.ledger().exam_openings().is_empty());
    assert_eq!(credit(parent.ledger(), 618, A), 0);
}

#[test]
fn non_opening_burn_uses_the_scheduled_end_even_after_interruption() {
    let parent = snapshot(499, 2, 80_000_000, 0);
    let mut j = begin(&parent, 483);
    let id = post(&mut j, 0, b'A');
    let parent = close(&parent, j).settled;
    let mut j = begin(&parent, 501);
    let close_action = [&[8], C.as_slice()].concat();
    include(&mut j, 1, &close_action, 400000, 0).unwrap();
    assert!(j.execute_authority_action(345360).is_err());
    j.finish_work(58256).unwrap();
    let parent = close(&parent, j).settled;
    let j = parent
        .begin_height(
            &parameters(&[]),
            BlockContext {
                pool: [44; 32],
                kind: BlockKind::Activation { migration: false },
                ..block(501)
            },
        )
        .unwrap();
    let input = closing(&[]);
    let mut header = template(&parent, &j, input, 0);
    header.pool = [44; 32];
    let mut parent = j.close(input, &header, None, 0).unwrap().settled;
    for height in 503..=517 {
        let mut j = begin(&parent, 503);
        if height == 505 {
            include(&mut j, 2, &opening(id, b'A'), 500000, 0).unwrap();
            j.execute_open(&Checks).unwrap();
            assert_eq!(j.receipts()[0].outcome, Outcome::Reverted(0));
        }
        parent = close(&parent, j).settled;
        assert_eq!(parent.ledger().seal_principal().unwrap(), DEPOSIT);
    }
    let before = parent.state().supply;
    let j = begin(&parent, 503);
    assert_eq!(j.height(), 518);
    assert_eq!(j.ledger().seal_principal().unwrap(), 0);
    let closed = close(&parent, j);
    assert_eq!(closed.burned, DEPOSIT);
    assert_eq!(closed.settled.state().supply, before - DEPOSIT + BLOCK_PAY);
    assert_eq!(parent.ledger().seal_principal().unwrap(), DEPOSIT);
    assert_eq!(
        close(&closed.settled, begin(&closed.settled, 503)).burned,
        0
    );
}

struct Evidence {
    target: Option<MinedSibling>,
    mismatch: bool,
    calls: usize,
}
impl DisputeChecks for Evidence {
    fn resolve(&mut self, _: &[u8]) -> Result<Option<MinedSibling>, Error> {
        Ok(self.target.take())
    }
    fn mismatch(&mut self, _: &MinedSibling, _: &[u8]) -> Result<bool, Error> {
        self.calls += 1;
        Ok(self.mismatch)
    }
}

/// The target's lock: twice the second reward and BlockPay, zero tips.
const FILED_BOND: u128 = 2 * (BLOCK_PAY + 771_604);
/// The forfeiture net of the reporter's quarter.
const FILED_BURN: u128 = FILED_BOND - FILED_BOND / 4;

fn filing(parent: &SettledLedger, valid: bool, mismatch: bool) -> (Vec<u8>, Evidence) {
    let j = begin(parent, 501);
    let mut header = template(parent, &j, closing(&[]), 1);
    header.bond = FILED_BOND; // twice the second reward and BlockPay, zero tips
    header.gain = 17180;
    header.improvements += 1;
    if !valid {
        header.parent[1] ^= 1;
    }
    let mut row = vec![0; 33];
    row[0] = 1;
    let item = h(
        HashContext::ExamResult,
        &[&[2, 0], Z.as_slice(), &Z, &Z, &row].concat(),
    );
    let mut items = vec![Z; 1544];
    items[0] = item;
    header.item_root = merkle_root(&items);
    let score = proof(parent, parent.ledger(), &header);
    let mut action = vec![55, 2, 0];
    action.extend(score.block_id(7));
    action.extend(row);
    ListProof::build(&items, 0).unwrap().encode(&mut action);
    assert_eq!(action.len(), 439);
    let target = MinedSibling {
        score,
        nonce: 7,
        tips: vec![],
        improvement: true,
        migration: false,
        draw: Z,
        before: Z,
        after: Z,
    };
    (
        action,
        Evidence {
            target: Some(target),
            mismatch,
            calls: 0,
        },
    )
}

#[test]
fn same_height_filing_charges_only_the_completed_verdict_and_all_fees() {
    let parent = with_mining(snapshot(508, 1, 4_000_000, 80_000_000), 60_000_000);
    for (valid, mismatch, limit, outcome, units, burn, calls) in [
        (true, true, 400000, Outcome::Success, 212272, FILED_BURN, 1),
        (true, false, 400000, Outcome::Success, 208304, 100000, 1),
        (true, false, 212271, Outcome::Exhausted(0), 212271, 0, 0),
        (false, true, 400000, Outcome::Reverted(0), 64752, 0, 0),
    ] {
        let mut j = begin(&parent, 501);
        let (action, mut checks) = filing(&parent, valid, mismatch);
        assert!(include(&mut j, 0, &action, limit, 1).is_err());
        let tx = include(&mut j, 0, &action, limit, 0).unwrap();
        assert_eq!(tx.intrinsic(), 63752);
        j.execute_filing(&mut checks, &parameters(&[])).unwrap();
        assert_eq!(checks.calls, calls);
        assert_eq!(j.receipts()[0].outcome, outcome);
        assert_eq!(j.receipts()[0].units, units);
        assert!(include(&mut j, 1, &action, limit, 0).is_err());
        let closed = close(&parent, j);
        assert_eq!(closed.burned, u128::from(units).div_ceil(1_000_000) + burn);
        let l = closed.settled.ledger();
        assert_eq!(
            credit(l, 609, A),
            if burn == FILED_BURN {
                FILED_BOND / 4
            } else {
                0
            }
        );
        assert_eq!(
            l.mining_grant(B).unwrap().unwrap().free,
            if burn == FILED_BURN {
                60_000_000 - FILED_BOND
            } else {
                60_000_000
            }
        );
        assert_eq!(
            l.spendable(A).unwrap(),
            4_000_000
                - u128::from(units).div_ceil(1_000_000)
                - if burn == 100000 { 100000 } else { 0 }
        );
        assert_eq!(
            l.outstanding().unwrap() + closed.burned,
            parent.state().supply + BLOCK_PAY
        );
        assert_eq!(
            parent.ledger().mining_grant(B).unwrap().unwrap().free,
            60_000_000
        );
        assert_eq!(credit(parent.ledger(), 609, A), 0);
    }
}

#[test]
fn mixed_block_reorg_restores_fee_reserves_mint_escrow_and_opening() {
    let a = attempt(199_991);
    let before = with_mining(
        snapshot(a.start - 1, 12960, 100_000_000, 20_000_000_000),
        11_000_000_000,
    );
    let core = commitment_core(a, A);
    let auth = master(1, SigningPurpose::CommitSign, &core);
    let mut registration = begin(&before, a.start);
    let commit = enroll_one_use(&mut registration, a, &core, &auth);
    let registered = close(&before, registration);
    assert_eq!(registered.burned, 1100);
    assert_eq!(
        registered.settled.state().supply,
        before.state().supply + BLOCK_PAY - 1100
    );
    assert_eq!(
        registered.settled.ledger().spendable(A).unwrap(),
        before.ledger().spendable(A).unwrap() - 1100
    );
    let mut parent = registered.settled;
    while parent.height() < 200_007 {
        parent = close(&parent, begin(&parent, a.start)).settled;
    }
    let kind = BlockKind::Improvement {
        attempt: a,
        start_root: commit.start_root(),
    };
    let params = parameters(&[]);
    let mut j = parent
        .begin_height(
            &params,
            BlockContext {
                kind,
                ..block(a.start)
            },
        )
        .unwrap();
    let award = AcceptedAward {
        commit: commit.id(),
        author: A,
        gain: 17180,
        bounty: None,
    };
    let (opening, authority) = signed_reveal(1, &commit);
    j.verify_enrolled_opening(&commit, &opening, &authority)
        .unwrap();
    assert_eq!(
        j.ledger().spendable(A).unwrap(),
        before.ledger().spendable(A).unwrap() - 1100
    );
    payment(&mut j, 0);
    let id = post(&mut j, 1, b'Z');
    let accepted = [award];
    let input = closing(&accepted);
    let mut header = template(&parent, &j, input, 1);
    header.state = j
        .preview_state_with_mining(input, Some(GRANT))
        .unwrap()
        .hash();
    let signed = proof(&parent, j.ledger(), &header);
    let closed = j.close(input, &header, Some(&signed), 0).unwrap();
    assert_eq!(closed.subsidy, 5_000_000_000);
    assert_eq!(closed.burned, 2);
    assert_eq!(closed.bond, 2 * (5_000_000_000 + BLOCK_PAY + 11));
    assert_eq!(closed.settled.state().epoch_supply, parent.state().supply);
    let l = closed.settled.ledger();
    assert_eq!(l.next_trial_seals(), 1);
    assert_eq!(l.seal_principal().unwrap(), DEPOSIT);
    assert_eq!(
        l.outstanding().unwrap(),
        parent.state().supply + closed.subsidy + BLOCK_PAY - closed.burned
    );
    assert_eq!(l.mining_grant(B).unwrap().unwrap().locked, closed.bond);
    assert_eq!(l.account(A).unwrap().unwrap().lanes[0], 2);
    assert!(l.seal(&id).is_some());
    let mut wrong = closed.settled.state().clone();
    wrong.supply -= DEPOSIT;
    assert!(SettledLedger::from_state(200008, 12961, wrong, l.clone()).is_err());
    let old = parent.ledger();
    assert_eq!(old.next_trial_seals(), 0);
    assert_eq!(old.account(A).unwrap().unwrap().lanes[0], 0);
    assert_eq!(old.mining_grant(B).unwrap().unwrap().locked, 0);
    assert!(old.seal(&id).is_none());
    assert_eq!(
        old.get(&LedgerKey::AcceptedCommit(award.commit)).unwrap(),
        None
    );
    assert_eq!(
        old.get(&LedgerKey::BlockFact { height: 200008 }).unwrap(),
        None
    );
    let mut alternative = begin(&parent, a.start);
    payment(&mut alternative, 0);
    let other = close(&parent, alternative);
    assert_eq!(other.settled.improvements(), 12960);
    assert_eq!(other.settled.state().epoch_supply, 0);
    assert_eq!(
        other.settled.state().supply,
        parent.state().supply - 1 + BLOCK_PAY
    );
    assert_eq!(other.burned, 1);
    assert_eq!(credit(other.settled.ledger(), 200108, B), BLOCK_PAY + 11);
    assert_eq!(
        other
            .settled
            .ledger()
            .mining_grant(B)
            .unwrap()
            .unwrap()
            .locked,
        0
    );
    assert_eq!(other.receipts.len(), 1);
}

#[test]
fn signed_inclusion_bounds_and_dispatch_exhaustion_preserve_the_parent() {
    let parent = snapshot(100, 1, 25_000_000, 0);
    let params = parameters(&[(7, "FeeTarget", 60_000), (7, "FeeLimit", 120_000)]);
    let mut j = parent.begin_height(&params, block(101)).unwrap();
    let action = [vec![0], C.to_vec(), Z.to_vec(), 100u128.encode_to_vec()].concat();
    for (bytes, limit) in [
        (&[54u8][..], 400000),
        (&action, TX_UNITS + 1),
        (&action, 58023),
        (&action[..80], 400000),
    ] {
        assert!(include(&mut j, 0, bytes, limit, 0).is_err());
        assert_eq!(j.ledger().root(), parent.state().ledger);
        assert!(j.receipts().is_empty());
    }
    include(&mut j, 0, &action, 58024, 3).unwrap();
    assert!(
        j.apply_transaction_effects(58024, |_, _, _| Ok(()))
            .is_err()
    );
    assert!(j.finish_work(58024).is_err());
    assert!(j.fail_work(58024, 1, true).is_err());
    assert!(j.burn_spendable(A, 1).is_err());
    assert!(j.preview_state(closing(&[])).is_err());
    j.fail_work(58024, 0, true).unwrap();
    assert_eq!(j.receipts()[0].outcome, Outcome::Exhausted(0));
    include(&mut j, 1, &action, TX_UNITS, 4).unwrap();
    assert!(j.fail_work(59024, 0, true).is_err());
    j.fail_work(59024, 0, false).unwrap();
    assert_eq!(j.receipts()[1].outcome, Outcome::Reverted(0));
    // Two bills of one unit each at B = 1, plus the tips.
    assert_eq!(j.ledger().spendable(A).unwrap(), 25_000_000 - 2 - 7);
    let mut over = j.clone();
    include(&mut over, 2, &action, 400000, 0).unwrap();
    assert!(over.finish_work(59024).is_err());
    assert_eq!(over.receipts().len(), 2);
    assert!(over.preview_state(closing(&[])).is_err());
    let input = closing(&[]);
    let mut t = template(&parent, &j, input, 0);
    assert!(j.clone().close(input, &t, None, 0).is_err());
    t.parameters = params.hash();
    let closed = j.close(input, &t, None, 0).unwrap();
    assert_eq!(closed.billed_work, 117048);
    assert_eq!(closed.settled.state().base_rate, 2);
    assert_eq!(closed.burned, 2);
    assert_eq!(credit(closed.settled.ledger(), 201, B), BLOCK_PAY + 7);
    assert_eq!(parent.ledger().spendable(A).unwrap(), 25_000_000);
    assert_eq!(parent.ledger().account(A).unwrap().unwrap().lanes[0], 0);
}

fn policy_one_parameters() -> SettlementParameters {
    let table = nacre_rules::ParameterTable::active();
    SettlementParameters::from_checked_table(&table.encode_to_vec()).unwrap()
}

fn policy_one_core(
    actions: &[u8],
    signer: Signer,
    until: u64,
    tip: u128,
    sponsor: bool,
) -> Vec<u8> {
    let mut core = vec![2, 0, 1, 0, 0, 0, 0, 0, 0, 0];
    TxSender {
        participant: TxParticipant {
            account: A,
            lane: 0,
            nonce: 0,
            initial: None,
        },
        signer,
    }
    .encode_with_caps(AuthorityCaps::default(), &mut core)
    .unwrap();
    1u128.encode(&mut core);
    tip.encode(&mut core);
    800000u64.encode(&mut core);
    until.encode(&mut core);
    sponsor
        .then_some(TxParticipant {
            account: B,
            lane: 15,
            nonce: 0,
            initial: None,
        })
        .encode(&mut core);
    core.extend(actions);
    core.push(0); // empty memo
    core
}

fn policy_one_signed(core: &[u8], sponsor: Option<SigningPurpose>) -> Vec<u8> {
    // Independently sign the exact Tx ID, including any malformed framing
    // the test wants to reach before proof verification.
    let sign = |seed, purpose| {
        let id = h(HashContext::Tx, core);
        let message = nacre_crypto::SigningMessage::from_digest(net(), purpose, &id);
        Proof::new(vec![key(seed).sign(&message).unwrap()]).unwrap()
    };
    let mut signed = vec![2, 0];
    signed.extend(core);
    sign(1, SigningPurpose::Tx).encode(&mut signed);
    sponsor.map(|purpose| sign(3, purpose)).encode(&mut signed);
    signed
}

#[test]
fn policy_one_transaction_versions_signing_and_receipt() {
    let parent = snapshot(100, 1, 2_000_000, 2_000_000);
    let block = BlockContext {
        kind: BlockKind::Activation { migration: false },
        ..block(101)
    };
    let terms = policy_one_parameters();
    let policy = terms.authority_policy();
    let prepared = parameters(&[]);
    let mut journal = parent.begin_height(&terms, block).unwrap();
    let mut actions = vec![1, 0];
    C.encode(&mut actions);
    Z.encode(&mut actions);
    100u128.encode(&mut actions);
    let core = policy_one_core(&actions, Signer::Master, 101, 3, true);
    let wire = policy_one_signed(&core, Some(SigningPurpose::TxSponsor));
    fn read(bytes: &[u8], policy: AuthorityPolicy) -> Result<SignedTx<'_>, Error> {
        let mut reader = Reader::new(bytes);
        let tx = SignedTx::read(&mut reader, policy)?;
        assert_eq!(reader.remaining(), 0);
        Ok(tx)
    }
    let parsed = read(&wire, policy).unwrap();
    assert_eq!(parsed.wire, wire);
    assert_eq!(parsed.core, core);
    let unsigned = UnsignedTx::read(&core, policy).unwrap();
    assert_eq!(unsigned.tags(), [0]);
    assert_eq!(unsigned.sender().participant.account, A);
    assert_eq!(unsigned.sponsor().unwrap().account, B);
    let tx_id = h(HashContext::Tx, &core);
    // Independent Python Tx.encode() for this sponsored payment.
    assert_eq!(
        tx_id,
        [
            0x43, 0xad, 0xee, 0x9d, 0x9c, 0x30, 0x9e, 0xdc, 0x22, 0x40, 0xda, 0xa9, 0x51, 0xb8,
            0xd4, 0x92, 0x2e, 0xd3, 0x68, 0xae, 0x5b, 0xc8, 0x1a, 0xdf, 0x7f, 0x55, 0x97, 0x3e,
            0x9e, 0x73, 0x29, 0x63,
        ],
    );
    let mut witness = vec![1, 0];
    witness.extend_from_slice(&wire[2 + core.len()..]);
    let witness_id = h(HashContext::TxWitness, &witness);
    let frame = parsed.sibling_frame(net(), 101).unwrap();
    assert_eq!((frame.id, frame.witness), (tx_id, witness_id));

    for (purpose, account) in [(SigningPurpose::Tx, A), (SigningPurpose::TxSponsor, B)] {
        let context = AccountSigningContext::from_transaction_core(
            net(),
            purpose,
            purpose.signer_role(),
            account,
            &core,
            policy,
        )
        .unwrap();
        let mut expected = b"NACRE\x01\x01\x00\x00\x00\x00\x00\x00\x00".to_vec();
        (purpose.as_str().len() as u8).encode(&mut expected);
        expected.extend(purpose.as_str().as_bytes());
        expected.extend(tx_id);
        assert_eq!(context.message().as_bytes(), expected);
    }
    assert_eq!(
        AccountSigningContext::from_transaction_core(
            net(),
            SigningPurpose::Tx,
            SigningPurpose::TxSponsor.signer_role(),
            A,
            &core,
            policy,
        ),
        Err(Error::InvalidValue("transaction signing role")),
    );

    for (offset, stage) in [
        (0, "signed transaction version"),
        (2, "transaction version"),
    ] {
        for version in [0u16, 1, 3] {
            let mut mixed = wire.clone();
            mixed[offset..offset + 2].copy_from_slice(&version.to_le_bytes());
            assert_eq!(
                read(&mixed, policy).unwrap_err(),
                Error::InvalidValue(stage)
            );
        }
    }
    assert_eq!(
        read(&wire, prepared.authority_policy()).unwrap_err(),
        Error::InvalidValue("signed transaction version"),
    );
    let mut predecessor = parent.begin_height(&prepared, block).unwrap();
    assert_eq!(
        predecessor
            .include_transaction(&parsed.request(net(), 1))
            .unwrap_err(),
        SettlementError::Ledger(Error::InvalidValue("transaction version")),
    );
    let wrong = policy_one_signed(&core, Some(SigningPurpose::Tx));
    let wrong = read(&wrong, policy).unwrap();
    assert!(
        journal
            .include_transaction(&wrong.request(net(), 1))
            .is_err()
    );
    assert_eq!(journal.ledger().root(), parent.state().ledger);
    assert!(journal.receipts().is_empty());

    let included = journal
        .include_transaction(&parsed.request(net(), 1))
        .unwrap();
    assert_eq!(included.id(), tx_id);
    assert_eq!(included.payer(), B);
    assert_eq!(journal.ledger().account(B).unwrap().unwrap().lanes[15], 1);
    assert_eq!(journal.ledger().account(A).unwrap().unwrap().lanes[0], 1);
    journal.execute_actions().unwrap();
    let [receipt] = journal.receipts() else {
        panic!("expected one receipt")
    };
    assert_eq!(receipt.outcome, Outcome::Success);
    let mut receipt_wire = vec![1, 0];
    receipt_wire.extend(tx_id);
    receipt_wire.extend([0, 0]); // success, no failed action
    receipt.units.encode(&mut receipt_wire);
    u128::from(receipt.units)
        .div_ceil(1_000_000)
        .encode(&mut receipt_wire);
    3u128.encode(&mut receipt_wire);
    receipt_wire.push(0); // no events
    assert_eq!(receipt.encode_to_vec(), receipt_wire);
    assert_eq!(Receipt::decode_exact(&receipt_wire).unwrap(), *receipt);
    assert_eq!(
        journal.transaction_roots(),
        TransactionRoots {
            count: 1,
            transactions: merkle_root(&[tx_id]),
            witnesses: merkle_root(&[witness_id]),
            receipts: merkle_root(&[receipt_wire]),
        }
    );
}

fn compact_actions(siblings: u8) -> Vec<u8> {
    let mut action = vec![1, 55, 1, 0];
    action.extend([[41u8; 32], [42; 32]].concat());
    action.extend([1, 0]);
    0u64.encode(&mut action);
    2104u64.encode(&mut action);
    siblings.encode(&mut action);
    action.extend(std::iter::repeat_n(43, 32 * usize::from(siblings)));
    action
}

#[test]
fn policy_one_compact_filing_frames_only_and_requires_first_master() {
    let terms = policy_one_parameters();
    let policy = terms.authority_policy();
    let actions = compact_actions(12);
    let filing = CompactFiling::decode_exact(&actions[2..]).unwrap();
    assert_eq!((filing.block, filing.result), ([41; 32], [42; 32]));
    let path = ListProof::decode_exact(filing.path).unwrap();
    assert_eq!(
        (path.index(), path.count(), path.siblings().len()),
        (0, 2104, 12)
    );
    assert_eq!(actions.len() - 2, 469);
    let core = policy_one_core(&actions, Signer::Master, 101, 0, false);
    let wire = policy_one_signed(&core, None);
    assert_eq!(wire.len(), 3953);
    let signed = SignedTx::read(&mut Reader::new(&wire), policy).unwrap();
    assert_eq!(
        signed.identity().0,
        [
            0x52, 0x45, 0xae, 0x96, 0x8e, 0xa7, 0xde, 0x48, 0x29, 0xe2, 0xb5, 0xc2, 0xaa, 0x98,
            0xd0, 0x3e, 0x3c, 0x7a, 0x75, 0x4f, 0xe3, 0x9e, 0xa6, 0x60, 0x08, 0x88, 0x9a, 0xe1,
            0xf7, 0x08, 0xdb, 0x49,
        ],
    );
    assert_eq!(
        UnsignedTx::read(&core, policy).unwrap().dispute_proof(),
        Some(&actions[2..])
    );
    for cap in wire.len() - 1..=wire.len() + 1 {
        let limits = AuthorityPolicy {
            signed_tx_bytes: wire.len() - 1,
            large_tx_bytes: cap,
            ..policy
        };
        assert_eq!(
            SignedTx::read(&mut Reader::new(&wire), limits).is_ok(),
            cap >= wire.len(),
        );
    }
    for height in [100, 101, 102] {
        assert_eq!(signed.sibling_frame(net(), height).is_ok(), height == 101);
    }

    for count in [0, 1, 63, 64, 65] {
        let actions = compact_actions(count);
        assert_eq!(actions.len() - 2, 85 + 32 * usize::from(count));
        let core = policy_one_core(&actions, Signer::Master, 101, 0, false);
        let wire = policy_one_signed(&core, None);
        assert_eq!(
            SignedTx::read(&mut Reader::new(&wire), policy).is_ok(),
            count <= 64
        );
    }
    let largest = compact_actions(64);
    let mut at_limit = largest[2..].to_vec();
    assert_eq!(at_limit.len(), CompactFiling::MAX_BYTES);
    assert!(CompactFiling::decode_exact(&at_limit[..at_limit.len() - 1]).is_err());
    assert!(CompactFiling::decode_exact(&at_limit).is_ok());
    at_limit.push(0);
    assert_eq!(
        CompactFiling::decode_exact(&at_limit),
        Err(Error::TrailingBytes(1))
    );
    for offset in [2, 68] {
        for version in [0, 2] {
            let mut wrong = actions.clone();
            wrong[offset] = version;
            let core = policy_one_core(&wrong, Signer::Master, 101, 0, false);
            assert!(matches!(
                UnsignedTx::read(&core, policy),
                Err(Error::UnsupportedVersion { expected: 1, actual }) if actual == u16::from(version)
            ));
        }
    }
    let mut nonminimal = actions.clone();
    nonminimal.splice(86..87, [0x8c, 0]);
    let core_bad = policy_one_core(&nonminimal, Signer::Master, 101, 0, false);
    assert!(UnsignedTx::read(&core_bad, policy).is_err());
    let mut mixed = actions.clone();
    mixed[0] = 2;
    mixed.extend([0; 81]);
    let core_bad = policy_one_core(&mixed, Signer::Master, 101, 0, false);
    assert!(matches!(
        UnsignedTx::read(&core_bad, policy),
        Err(Error::InvalidValue("sole action"))
    ));

    let mut legacy = vec![1, 55, 2, 0];
    legacy.extend([41; 32]);
    legacy.extend([0; 33]); // legacy narrow loss row
    legacy.extend(filing.path);
    let mut old = policy_one_core(&legacy, Signer::Master, 101, 0, false);
    assert!(matches!(
        UnsignedTx::read(&old, policy),
        Err(Error::UnsupportedVersion {
            expected: 1,
            actual: 2
        })
    ));
    old[0] = 1;
    assert!(UnsignedTx::read(&old, AuthorityPolicy::default()).is_ok());
    let mut compact_under_old_rules = core.clone();
    compact_under_old_rules[0] = 1;
    assert!(matches!(
        UnsignedTx::read(&compact_under_old_rules, AuthorityPolicy::default()),
        Err(Error::UnsupportedVersion {
            expected: 2,
            actual: 1
        }),
    ));

    let parent = snapshot(100, 1, 2_000_000, 2_000_000);
    let mut journal = parent.begin_height(&terms, block(101)).unwrap();
    let opening = journal.ledger().root();
    for (signer, tip, until, stage) in [
        (
            Signer::Session { key_id: 7 },
            0,
            101,
            "filing and exam posts require Master",
        ),
        (
            Signer::Recovery,
            0,
            101,
            "filing and exam posts require Master",
        ),
        (Signer::Master, 1, 101, "transaction fee, work or expiry"),
        (Signer::Master, 0, 100, "transaction fee, work or expiry"),
        (Signer::Master, 0, 102, "transaction fee, work or expiry"),
    ] {
        let core = policy_one_core(&actions, signer, until, tip, false);
        let wire = policy_one_signed(&core, None);
        let tx = SignedTx::read(&mut Reader::new(&wire), policy).unwrap();
        assert_eq!(
            journal
                .include_transaction(&tx.request(net(), 1))
                .unwrap_err(),
            SettlementError::Ledger(Error::InvalidValue(stage)),
        );
        assert_eq!(journal.ledger().root(), opening);
        assert!(journal.receipts().is_empty());
    }
    struct NoSiblingLookup;
    impl DisputeChecks for NoSiblingLookup {
        fn resolve(&mut self, _: &[u8]) -> Result<Option<MinedSibling>, Error> {
            panic!("compact filing reached the legacy resolver");
        }
        fn mismatch(&mut self, _: &MinedSibling, _: &[u8]) -> Result<bool, Error> {
            panic!("compact filing reached the legacy scorer");
        }
    }
    let mut first = journal.clone();
    let included = first
        .include_transaction(&signed.request(net(), 1))
        .unwrap();
    assert_eq!(included.intrinsic() + 1000, 65248);
    assert_eq!(
        first.execute_filing(&mut NoSiblingLookup, &terms),
        Err(SettlementError::UnsupportedValidSemantics { tag: 55 }),
    );
    assert!(first.receipts().is_empty());

    // An ordinary payment from B leaves A's original nonce available, so
    // the rejected A filing reaches the transaction order check.
    let mut ordinary = vec![1, 0];
    C.encode(&mut ordinary);
    Z.encode(&mut ordinary);
    100u128.encode(&mut ordinary);
    let mut ordinary = policy_one_core(&ordinary, Signer::Master, 101, 0, false);
    ordinary[10..42].copy_from_slice(&B);
    let id = h(HashContext::Tx, &ordinary);
    let message = nacre_crypto::SigningMessage::from_digest(net(), SigningPurpose::Tx, &id);
    let proof = Proof::new(vec![key(3).sign(&message).unwrap()]).unwrap();
    journal
        .include_transaction(&TransactionRequest {
            net: net(),
            core: &ordinary,
            sender_proof: &proof,
            payer_proof: None,
            base_rate: 1,
        })
        .unwrap();
    journal.execute_actions().unwrap();
    let after = journal.ledger().root();
    assert_eq!(
        journal
            .include_transaction(&signed.request(net(), 1))
            .unwrap_err(),
        SettlementError::Ledger(Error::InvalidValue("transaction order")),
    );
    assert_eq!(journal.ledger().root(), after);
    assert_eq!(journal.receipts().len(), 1);
}

#[test]
fn v2_balance_proof_binds_block_state_key_and_exact_leaf_path() {
    use nacre_state::AuthenticatedHeader;
    let parent = snapshot(100, 1, 1_000_000, 0);
    let closed = close(&parent, begin(&parent, 101));
    let s = closed.settled.state();
    let ledger = closed.settled.ledger();
    let header = AuthenticatedHeader::from_checked_block(P, s.hash());
    for key in [
        LedgerKey::BlockFact { height: 101 },
        LedgerKey::Account([42; 32]),
    ] {
        let mut bytes = 2u16.encode_to_vec();
        P.encode(&mut bytes);
        s.encode(&mut bytes);
        ledger.prove(&key).unwrap().encode(&mut bytes);
        assert_eq!(
            verify_balance_proof(&bytes, &header, &key).unwrap(),
            ledger.get(&key).unwrap()
        );
        assert!(verify_balance_proof(&bytes, &header, &LedgerKey::Account(A)).is_err());
        for pos in [2, 34, 36, 100, 116] {
            let mut bad = bytes.clone();
            bad[pos] ^= 1;
            assert!(verify_balance_proof(&bad, &header, &key).is_err());
        }
        bytes.push(0);
        assert!(verify_balance_proof(&bytes, &header, &key).is_err());
    }
}

#[test]
fn balance_proof_rejects_noncanonical_accepted_commit() {
    use nacre_state::{AuthenticatedHeader, StateTree};

    let key = LedgerKey::AcceptedCommit([11; 32]);
    let fact = LedgerLeaf::AcceptedCommit(AcceptedCommit {
        height: 127,
        accepted_position: 1,
        author: A,
        gain: 1,
        bounty: None,
    });
    let wire = fact.encode_for(&key).unwrap();
    assert_eq!(LedgerLeaf::decode_exact_for(&key, &wire).unwrap(), fact);
    let mut old = wire.clone();
    old[0] = 1;
    let mut trailing = wire.clone();
    trailing.push(0);
    for value in [old, trailing] {
        assert!(LedgerLeaf::decode_exact_for(&key, &value).is_err());
        let mut tree = StateTree::new();
        tree.insert(key.state_key(), value);
        let state = SettlementState {
            ledger: tree.root(),
            ..snapshot(126, 0, 0, 0).state().clone()
        };
        let header = AuthenticatedHeader::from_checked_block(P, state.hash());
        let mut proof = 2u16.encode_to_vec();
        P.encode(&mut proof);
        state.encode(&mut proof);
        tree.prove_ledger(&key.state_key())
            .unwrap()
            .encode(&mut proof);
        assert!(verify_balance_proof(&proof, &header, &key).is_err());
    }
}

#[test]
fn trial_window_and_proposed_inventory() {
    let params = parameters(&[]);
    assert_eq!(
        params.hash(),
        nacre_replay::parse_hash(
            "6e2473fd84b6cbfb0bb223399520644a2bb7e694dedab47f67aa378b0a1c4c1f"
        )
        .unwrap()
    );
    assert_eq!(params.authority_policy(), AuthorityPolicy::default());
    let parent = snapshot(107, 1, 0, 0);
    for (start, allowed) in [
        (90, false),
        (91, true),
        (101, false),
        (102, false),
        (108, false),
    ] {
        let ctx = BlockContext {
            kind: BlockKind::Improvement {
                attempt: attempt(start),
                start_root: parent.ledger().root(),
            },
            ..block(start)
        };
        assert_eq!(parent.begin_height(&params, ctx).is_ok(), allowed);
    }
}

#[test]
fn seal_funding_and_frozen_maturity_survive_a_parameter_change() {
    // The reserve must fit separately even if most of it will be refunded.
    // DEPOSIT alone, one unit short of DEPOSIT and the one-unit reserve.
    let short = snapshot(499, 2, DEPOSIT, 0);
    let mut j = begin(&short, 483);
    include(&mut j, 0, &seal(b'A'), 500000, 0).unwrap();
    j.execute_seal().unwrap();
    assert_eq!(j.receipts()[0].outcome, Outcome::Reverted(0));
    assert_eq!(j.ledger().next_trial_seals(), 0);
    assert_eq!(close(&short, j).burned, 1);

    let origin = snapshot(499, 2, 60_000_000, 0);
    let mut j = begin(&origin, 500);
    let id = post(&mut j, 0, b'A');
    let parent = ready(&close(&origin, j).settled);
    let mut j = begin(&parent, 503);
    assert_eq!(
        j.ledger().seal(&id).unwrap().assigned,
        Some((attempt(501), 518))
    );
    include(&mut j, 1, &opening(id, b'A'), 500000, 0).unwrap();
    j.execute_open(&Checks).unwrap();
    assert_eq!(
        j.receipts()[0].outcome,
        Outcome::Opened(PostVerdict::Agreement)
    );
    let parent = close(&parent, j).settled;

    // The per-byte factor is fixed; the fixed part of new seal deposits changes.
    let active = parameters(&[(7, "Maturity", 40), (8, "ExamDeposit", 2_000_000)]);
    let j = parent
        .begin_height(
            &active,
            BlockContext {
                kind: BlockKind::Activation { migration: false },
                ..block(504)
            },
        )
        .unwrap();
    let input = closing(&[]);
    let mut t = template(&parent, &j, input, 0);
    t.parameters = active.hash();
    let settled = j.close(input, &t, None, 0).unwrap().settled;
    assert_eq!(credit(settled.ledger(), 558, A), 0);
    assert_eq!(credit(settled.ledger(), 618, A), DEPOSIT);
    assert_eq!(settled.ledger().seal_principal().unwrap(), 0);
}

#[test]
fn missing_tokenizer_leaves_the_same_opening_pending_for_retry() {
    struct Offline;
    impl ExamChecks for Offline {
        fn duplicate(&self, _: Hash, _: Hash, _: &[u32]) -> Result<bool, Error> {
            Ok(false)
        }
        fn tokenize(&self, _: &str) -> Result<Vec<u32>, Error> {
            Err(Error::InvalidValue("tokenizer unavailable"))
        }
    }

    let origin = snapshot(499, 2, 60_000_000, 0);
    let mut j = begin(&origin, 483);
    let id = post(&mut j, 0, b'A');
    let parent = ready(&close(&origin, j).settled);
    let mut j = begin(&parent, 501);
    include(&mut j, 1, &opening(id, b'A'), 500000, 0).unwrap();
    let reserved = j.ledger().root();
    assert!(j.execute_open(&Offline).is_err());
    assert_eq!(j.ledger().root(), reserved);
    assert_eq!(j.ledger().seal_principal().unwrap(), DEPOSIT);
    assert!(j.receipts().is_empty());
    assert!(j.preview_state(closing(&[])).is_err());
    j.execute_open(&Checks).unwrap();
    let closed = close(&parent, j);
    assert_eq!(closed.burned, 1);
    assert_eq!(closed.receipts.len(), 1);
    assert_eq!(credit(closed.settled.ledger(), 618, A), DEPOSIT);
}

#[test]
fn filing_requires_the_exact_item_path_and_separate_deposit_before_scoring() {
    // The 100_000 filing deposit plus the one-unit reserve at B = 1.
    for (balance, damage_path) in [(100_000, false), (100_001, true)] {
        let parent = with_mining(snapshot(508, 1, balance, 80_000_000), 60_000_000);
        let mut j = begin(&parent, 501);
        let (mut action, mut checks) = filing(&parent, true, true);
        if damage_path {
            *action.last_mut().unwrap() ^= 1;
        }
        include(&mut j, 0, &action, 400000, 0).unwrap();
        j.execute_filing(&mut checks, &parameters(&[])).unwrap();
        assert_eq!(checks.calls, 0);
        // Missing local funds are visible before requesting the sibling.
        assert_eq!(checks.target.is_some(), !damage_path);
        assert_eq!(j.receipts()[0].outcome, Outcome::Reverted(0));
        let closed = close(&parent, j);
        assert_eq!(closed.burned, 1);
        assert_eq!(
            closed
                .settled
                .ledger()
                .mining_grant(B)
                .unwrap()
                .unwrap()
                .free,
            60_000_000
        );
        assert_eq!(credit(closed.settled.ledger(), 609, A), 0);
    }
}

fn close_payment(
    parent: &SettledLedger,
    j: HeightJournal<'_>,
    terms: &SettlementParameters,
) -> ClosedHeight {
    let input = closing(&[]);
    let roots = j.transaction_roots();
    let header = ScoreTemplate {
        version: 6,
        network: 1,
        fork: 0,
        genesis: Z,
        height: j.height(),
        parent: P,
        time_ms: 1,
        work: 1,
        producer: B,
        rules: Z,
        parameters: terms.hash(),
        pool: BASE,
        guards: Z,
        model: Z,
        state: j.preview_state(input).unwrap().hash(),
        tx_count: roots.count,
        tx_root: roots.transactions,
        witness_root: roots.witnesses,
        receipt_root: roots.receipts,
        item_count: 0,
        item_root: merkle_root(&[] as &[Hash]),
        gain: 0,
        last_target: 17180,
        improvements: parent.improvements(),
        package_bytes: 7,
        part_root: Z,
        body_id: [88; 32],
        bond: 0,
    };
    j.close(input, &header, None, 0).unwrap()
}

#[test]
fn mining_grant_leaf_and_absence_are_bound_to_the_checked_state() {
    use nacre_state::AuthenticatedHeader;
    let table = nacre_rules::ParameterTable::default();
    let terms = SettlementParameters::from_checked_table(&table.encode_to_vec()).unwrap();
    let parent = snapshot(100, 0, 10_000_000, 0);
    let mut journal = parent
        .begin_staggered_height(&terms, block(101), Some(attempt(101)))
        .unwrap();
    let mut action = vec![42];
    action.extend(key(14).public_key().unwrap().to_nbe());
    2_000_000u128.encode(&mut action);
    include(&mut journal, 0, &action, 400_000, 0).unwrap();
    journal.execute_mining_grant().unwrap();
    let closed = close_payment(&parent, journal, &terms);
    assert_eq!(closed.receipts[0].outcome, Outcome::Success);
    assert_eq!(closed.receipts[0].units, 372_320);
    let ledger = closed.settled.ledger();
    let state = closed.settled.state();
    let header = AuthenticatedHeader::from_checked_block(P, state.hash());
    for (owner, length) in [(A, Some(2140)), (B, None)] {
        let key = LedgerKey::MiningGrant(owner);
        let expected = ledger.get(&key).unwrap();
        assert_eq!(expected.as_ref().map(LedgerLeaf::encoded_len), length);
        let mut wire = 2u16.encode_to_vec();
        P.encode(&mut wire);
        state.encode(&mut wire);
        ledger.prove(&key).unwrap().encode(&mut wire);
        assert_eq!(
            verify_balance_proof(&wire, &header, &key).unwrap(),
            expected
        );
        assert!(verify_balance_proof(&wire, &header, &LedgerKey::Account(owner)).is_err());
    }
}

#[test]
fn open_503() {
    let table = nacre_rules::ParameterTable::default();
    let terms = SettlementParameters::from_checked_table(&table.encode_to_vec()).unwrap();
    let mut parent = snapshot(498, 0, 400_000_000, 0);
    let mut seals = Vec::new();
    let mut first_view = Vec::new();
    let mut second_view = Vec::new();
    let mut nonce = 0;
    for height in 499..=618 {
        let mut j = parent
            .begin_staggered_height(&terms, block(height), Some(attempt(height)))
            .unwrap();
        match height {
            499 | 500 => {
                for _ in 0..4 {
                    let value = b'A' + nonce as u8;
                    seals.push(post(&mut j, nonce, value));
                    nonce += 1;
                }
                let previous = j.ledger().root();
                assert!(include(&mut j, nonce, &seal(b'Z'), 500_000, 0).is_err());
                assert_eq!(j.ledger().root(), previous);
            }
            502 => {
                let early = opening(seals[4], b'E');
                include(&mut j, nonce, &early, 500_000, 0).unwrap();
                j.execute_open(&Checks).unwrap();
                assert_eq!(j.receipts()[0].outcome, Outcome::Reverted(0));
                assert!(j.ledger().seal(&seals[4]).is_some());
                nonce += 1;
            }
            503 => {
                // Both starts are open at 503. A failed attempt uses one
                // of the four dispatches even though it produces no opening.
                assert_eq!(
                    j.ledger().seal(&seals[0]).unwrap().assigned,
                    Some((attempt(500), 517))
                );
                assert_eq!(
                    j.ledger().seal(&seals[4]).unwrap().assigned,
                    Some((attempt(501), 518))
                );
                let failed = opening(Z, b'Z');
                include(&mut j, nonce, &failed, 500_000, 0).unwrap();
                j.execute_open(&Checks).unwrap();
                assert_eq!(j.receipts()[0].outcome, Outcome::Reverted(0));
                nonce += 1;
                for at in [0, 4, 5] {
                    let action = opening(seals[at], b'A' + at as u8);
                    let tx = include(&mut j, nonce, &action, 500_000, 0).unwrap();
                    j.execute_open(&Checks).unwrap();
                    assert_eq!(
                        j.receipts().last().unwrap().outcome,
                        Outcome::Opened(PostVerdict::Agreement)
                    );
                    if at == 0 {
                        first_view.push(tx.id());
                    } else {
                        second_view.push(tx.id());
                    }
                    nonce += 1;
                }
                let fifth = opening(seals[6], b'G');
                assert!(include(&mut j, nonce, &fifth, 500_000, 0).is_err());
            }
            504 => {
                assert_eq!(j.exam_openings_at(500), first_view);
                j.discard_exam_view(500);
                let late = opening(seals[1], b'B');
                include(&mut j, nonce, &late, 500_000, 0).unwrap();
                j.execute_open(&Checks).unwrap();
                assert_eq!(j.receipts()[0].outcome, Outcome::Reverted(0));
                let action = opening(seals[6], b'G');
                let tx = include(&mut j, nonce + 1, &action, 500_000, 0).unwrap();
                j.execute_open(&Checks).unwrap();
                second_view.push(tx.id());
            }
            505 => {
                assert_eq!(j.exam_openings_at(501), second_view);
                j.discard_exam_view(501);
                assert_eq!(credit(j.ledger(), 617, A), DEPOSIT);
                assert_eq!(credit(j.ledger(), 618, A), 3 * DEPOSIT);
                nonce += 2;
                let late = opening(seals[7], b'H');
                include(&mut j, nonce, &late, 500_000, 0).unwrap();
                j.execute_open(&Checks).unwrap();
                assert_eq!(j.receipts()[0].outcome, Outcome::Reverted(0));
                assert!(j.ledger().seal(&seals[7]).is_some());
            }
            517 => assert_eq!(j.ledger().seal_principal().unwrap(), DEPOSIT),
            518 => {
                assert_eq!(j.ledger().seal_principal().unwrap(), 0);
                assert!(j.ledger().seal(&seals[7]).is_none());
            }
            618 => {
                assert_eq!(credit(parent.ledger(), 618, A), 3 * DEPOSIT);
                assert_eq!(credit(j.ledger(), 618, A), 0);
                assert_eq!(
                    j.ledger().spendable(A).unwrap() - parent.ledger().spendable(A).unwrap(),
                    3 * DEPOSIT
                );
            }
            _ => {}
        }
        parent = close_payment(&parent, j, &terms).settled;
    }
}

#[test]
fn seal_500() {
    let parent = snapshot(499, 0, 100_000_000, 0);
    let mut journal = begin(&parent, 500);
    let mut invalid = seal(b'Z');
    let len = invalid.len();
    invalid[len - 16..].fill(0);
    include(&mut journal, 0, &invalid, 500_000, 0).unwrap();
    journal.execute_seal().unwrap();
    assert_eq!(journal.receipts()[0].outcome, Outcome::Reverted(0));
    let ids = (*b"ABC").map(|letter| {
        let nonce = u64::from(letter - b'A' + 1);
        post(&mut journal, nonce, letter)
    });
    let terms = ExamOpen::from_action(&opening(ids[0], b'A'))
        .unwrap()
        .terms();
    let escrow = journal.ledger().seal(&ids[0]).unwrap();
    assert_eq!(escrow.terms, terms);
    assert_eq!(escrow.length, opening(ids[0], b'A').len());
    assert_eq!(escrow.assigned, None);
    assert!(include(&mut journal, 4, &seal(b'D'), 500_000, 0).is_err());
    let closed = close(&parent, journal);
    assert_eq!(
        closed
            .wallet_events
            .iter()
            .filter(|e| e.kind == WalletKind::PendingSeal)
            .count(),
        3
    );
    let assigned = begin(&closed.settled, 501);
    for id in ids {
        let escrow = assigned.ledger().seal(&id).unwrap();
        assert_eq!(escrow.assigned, Some((attempt(501), 518)));
        assert_eq!(escrow.deadline(), 518);
    }
}
