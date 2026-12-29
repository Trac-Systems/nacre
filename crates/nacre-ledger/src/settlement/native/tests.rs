use nacre_codec::{Encode, merkle_root};
use nacre_crypto::{HybridSecretKey, Net, SigningMessage, SigningPurpose};
use nacre_rules::grants::ScoreRows;

use super::*;
use crate::{
    Account, AuthRule, BlockContext, BlockKind, LedgerLeaf, Proof, ScoreTemplate, SettledLedger,
    SettlementState, SignedTx, Signer, TxParticipant, TxSender, score_signing_message,
    verify_mining_score_rows,
};

struct WrongRow(Option<MinedSibling>, SettlementParameters);

impl DisputeChecks for WrongRow {
    fn resolve(&mut self, _: &[u8]) -> Result<Option<MinedSibling>, Error> {
        Ok(self.0.take())
    }

    fn resolve_compact(
        &mut self,
        _: CompactFiling<'_>,
        _: &ListProof,
    ) -> Result<Option<MinedSibling>, SettlementError> {
        Ok(self.0.take())
    }

    fn target_terms(&self) -> Option<SettlementParameters> {
        Some(self.1)
    }

    fn mismatch(&mut self, _: &MinedSibling, _: &[u8]) -> Result<bool, Error> {
        Ok(true)
    }
}

#[test]
fn v6_migration_filing_credits_under_replacement_terms() {
    const HEIGHT: u64 = 10_081;
    let origin = crate::fixture_table::parameters(&[(7, "Maturity", 99)]);
    let current = crate::fixture_table::parameters(&[
        (7, "ReporterDenominator", 5),
        (8, "ScoreDeposit", 100_001),
    ]);
    let net = Net::new(1, 0).unwrap();
    let producer = [1; 32];
    let reporter = [2; 32];
    let grant = [3; 32];
    let key = HybridSecretKey::from_seeds(&[4; 32], &[5; 32]).unwrap();
    let miner = HybridSecretKey::from_seeds(&[13; 32], &[14; 32]).unwrap();
    let public = key.public_key().unwrap();
    let mut ledger = Ledger::new();
    for account in [producer, reporter] {
        // The producer also funds a grant above the migration lock.
        let balance = if account == producer {
            70_000_000
        } else {
            10_000_000
        };
        let mut body = Account::with_balance(balance);
        body.auth = Some(AuthRule::Single(Box::new(public.clone())));
        ledger
            .insert(
                LedgerKey::Account(account),
                LedgerLeaf::Account(Box::new(body)),
            )
            .unwrap();
    }
    ledger
        .open_mining_grant(
            producer,
            grant,
            &miner.public_key().unwrap(),
            60_000_000,
            current.deposit_rate,
        )
        .unwrap();
    let parent = SettledLedger::from_state(
        HEIGHT - 1,
        0,
        SettlementState {
            ledger: ledger.root(),
            minimum: 1,
            supply: ledger.outstanding().unwrap(),
            epoch_supply: 0,
            tail: false,
            base_rate: 1,
            upgrade: [0; 32],
        },
        ledger,
    )
    .unwrap();
    let context = BlockContext {
        net,
        genesis: [6; 32],
        parent: [7; 32],
        pool: [8; 32],
        kind: BlockKind::Activation { migration: true },
    };
    let item = [0; 33];
    let draw = [9; 32];
    let before = [10; 32];
    let after = [11; 32];
    let mut leaves = vec![[0; 32]; STORED_ROWS as usize];
    leaves[0] = h(
        HashContext::ExamResult,
        &[&[2, 0][..], &draw, &before, &after, &item].concat(),
    );
    let template = ScoreTemplate {
        version: 6,
        network: net.network_id(),
        fork: net.fork_id(),
        genesis: context.genesis,
        height: HEIGHT,
        parent: context.parent,
        time_ms: HEIGHT,
        work: 8,
        producer,
        rules: [12; 32],
        parameters: origin.hash(),
        pool: context.pool,
        guards: [0; 32],
        model: after,
        state: [0; 32],
        tx_count: 0,
        tx_root: merkle_root(&[] as &[Hash]),
        witness_root: merkle_root(&[] as &[Hash]),
        receipt_root: merkle_root(&[] as &[Hash]),
        item_count: STORED_ROWS,
        item_root: merkle_root(&leaves),
        gain: 0,
        last_target: 1,
        improvements: 0,
        body_id: [0; 32],
        package_bytes: 0,
        part_root: [0; 32],
        bond: 2 * nacre_rewards::BLOCK_PAY,
    };
    let prefix = template.encode_to_vec();
    let rows = ScoreRows::MIGRATION;
    let policy = origin.authority_policy();
    let message = score_signing_message(net, &prefix, &grant, policy, rows).unwrap();
    let mut proof = grant.to_vec();
    proof.extend(miner.sign(&message).unwrap().to_nbe().unwrap());
    let ledger = parent.ledger();
    let score =
        verify_mining_score_rows(ledger, ledger, net, &prefix, &proof, policy, rows).unwrap();
    let mut core = 1u16.encode_to_vec();
    net.network_id().encode(&mut core);
    net.fork_id().encode(&mut core);
    TxSender {
        participant: TxParticipant {
            account: reporter,
            lane: 0,
            nonce: 0,
            initial: None,
        },
        signer: Signer::Master,
    }
    .encode_with_caps(policy.caps, &mut core)
    .unwrap();
    1u128.encode(&mut core);
    0u128.encode(&mut core);
    500_000u64.encode(&mut core);
    HEIGHT.encode(&mut core);
    core.extend([0, 1, 55, 2, 0]);
    score.block_id(0).encode(&mut core);
    core.extend(item);
    ListProof::build(&leaves, 0).unwrap().encode(&mut core);
    core.push(0);
    let mut wire = 1u16.encode_to_vec();
    wire.extend(&core);
    let message = SigningMessage::from_core(net, SigningPurpose::Tx, &core).unwrap();
    Proof::new(vec![key.sign(&message).unwrap()])
        .unwrap()
        .encode(&mut wire);
    wire.push(0);
    let tx = SignedTx::read(&mut Reader::new(&wire), current.authority_policy()).unwrap();
    let mut journal = parent.begin_height(&current, context).unwrap();
    journal.include_transaction(&tx.request(net, 1)).unwrap();
    journal
        .execute_filing(
            &mut WrongRow(
                Some(MinedSibling {
                    score,
                    nonce: 0,
                    tips: vec![],
                    improvement: false,
                    migration: true,
                    draw,
                    before,
                    after,
                }),
                origin,
            ),
            &current,
        )
        .unwrap();
    let credit = |unlock| {
        journal
            .ledger()
            .get(&LedgerKey::ImmatureCredit {
                unlock,
                account: reporter,
            })
            .unwrap()
    };
    assert_eq!(
        credit(10_181),
        Some(LedgerLeaf::ImmatureCredit(crate::ImmatureCredit {
            amount: 12_500_000
        }))
    );
    assert_eq!(credit(10_180), None);
    let due = LedgerKey::ImmatureCredit {
        unlock: 10_181,
        account: reporter,
    }
    .due_key(10_181)
    .unwrap();
    assert_eq!(
        journal.ledger().get(&due).unwrap(),
        Some(LedgerLeaf::Due(crate::DueEvent::Mature {
            amount: 12_500_000,
            recipient: reporter,
        })),
    );
    let receipt = &journal.receipts()[0];
    assert_eq!(receipt.outcome, Outcome::Success);
    assert_eq!(
        journal.ledger().spendable(reporter).unwrap(),
        10_000_000 - receipt.fee_burned
    );
    assert!(journal.wallet_events.contains(&WalletEvent::native(
        WalletKind::Reporter,
        Some(tx.identity().0),
        reporter,
        12_500_000,
        Some(10_181),
    )));
}

/// The filing preflight of one backed founding sibling with a lock of twice
/// BlockPay and no tips under the founding `table`. `rows` is the
/// authenticated row context of its score, `migration` and `improvement`
/// the resolved comparison kind and issuance. After 12,959 improvements
/// the next improvement reward is 50 coins.
fn founding_filing(
    table: &nacre_rules::ParameterTable,
    rows: ScoreRows,
    migration: bool,
    improvement: bool,
    index: usize,
) -> Option<FilingTerms> {
    let founding = founding_sibling(table, rows, migration, improvement, index, None);
    let journal = founding
        .parent
        .begin_height(&founding.terms, founding.context)
        .unwrap();
    journal
        .filing_preflight(
            journal.ledger(),
            REPORTER,
            1000,
            &founding.target,
            &founding.filing,
            founding.terms,
        )
        .unwrap()
        .map(|preflight| preflight.terms)
}

const FOUNDING_HEIGHT: u64 = 13_000;
const REPORTER: Hash = [2; 32];

/// One backed founding sibling, its parent and its compact Filing 1. With
/// `session`, the reporter also holds that grant as session key 0.
struct FoundingSibling {
    terms: SettlementParameters,
    parent: SettledLedger,
    context: BlockContext,
    target: MinedSibling,
    filing: Vec<u8>,
}

fn founding_sibling(
    table: &nacre_rules::ParameterTable,
    rows: ScoreRows,
    migration: bool,
    improvement: bool,
    index: usize,
    session: Option<crate::SessionGrant>,
) -> FoundingSibling {
    const HEIGHT: u64 = FOUNDING_HEIGHT;
    let terms = SettlementParameters::from_checked_table(&table.encode_to_vec()).unwrap();
    let policy = terms.authority_policy();
    let net = Net::new(1, 0).unwrap();
    let (producer, reporter, grant) = ([1; 32], [2; 32], [3; 32]);
    let key = HybridSecretKey::from_seeds(&[4; 32], &[5; 32]).unwrap();
    let miner = HybridSecretKey::from_seeds(&[13; 32], &[14; 32]).unwrap();
    let mut ledger = Ledger::new();
    ledger.bind_safety(terms.safety().copied()).unwrap();
    for account in [producer, reporter] {
        // The producer also funds a grant above the migration lock.
        let balance = if account == producer {
            70_000_000
        } else {
            10_000_000
        };
        let mut body = Account::with_balance(balance);
        body.auth = Some(AuthRule::Single(Box::new(key.public_key().unwrap())));
        ledger
            .insert(
                LedgerKey::Account(account),
                LedgerLeaf::Account(Box::new(body)),
            )
            .unwrap();
    }
    ledger
        .open_mining_grant(
            producer,
            grant,
            &miner.public_key().unwrap(),
            60_000_000,
            terms.deposit_rate,
        )
        .unwrap();
    if let Some(grant) = session {
        let mut entry = crate::SessionEntry {
            depositor: reporter,
            rate: terms.deposit_rate,
            deposit: 0,
            epoch: 0,
            grant,
            spent: nacre_codec::List::new(vec![crate::Ring::default()]).unwrap(),
        };
        entry.deposit = entry.required_deposit().unwrap();
        let mut body = ledger.account(reporter).unwrap().unwrap();
        body.session_key_next_id = 1;
        body.session_count = 1;
        body.balance -= entry.deposit;
        body.locked_deposit += entry.deposit;
        ledger.update_account(reporter, body).unwrap();
        ledger.write_session(reporter, 0, entry, false).unwrap();
    }
    let parent = SettledLedger::from_state(
        HEIGHT - 1,
        12_959,
        SettlementState {
            ledger: ledger.root(),
            minimum: 1,
            supply: ledger.outstanding().unwrap(),
            epoch_supply: 0,
            tail: false,
            base_rate: 1,
            upgrade: [0; 32],
        },
        ledger,
    )
    .unwrap();
    let context = BlockContext {
        net,
        genesis: [6; 32],
        parent: [7; 32],
        pool: [8; 32],
        kind: BlockKind::Activation { migration: true },
    };
    let items = rows.item_count(policy.training_version).unwrap();
    let result = [9; 32];
    let mut leaves = vec![[0; 32]; items as usize];
    leaves[index] = result;
    let template = ScoreTemplate {
        version: 8,
        network: net.network_id(),
        fork: net.fork_id(),
        genesis: context.genesis,
        height: HEIGHT,
        parent: context.parent,
        time_ms: HEIGHT,
        work: 8,
        producer,
        rules: [12; 32],
        parameters: terms.hash(),
        pool: context.pool,
        guards: [0; 32],
        model: [11; 32],
        state: [0; 32],
        tx_count: 0,
        tx_root: merkle_root(&[] as &[Hash]),
        witness_root: merkle_root(&[] as &[Hash]),
        receipt_root: merkle_root(&[] as &[Hash]),
        item_count: items,
        item_root: merkle_root(&leaves),
        gain: 0,
        last_target: 1,
        improvements: 12_959,
        body_id: [0; 32],
        package_bytes: 0,
        part_root: [0; 32],
        bond: 2 * nacre_rewards::BLOCK_PAY,
    };
    let prefix = template.encode_to_vec();
    let message = score_signing_message(net, &prefix, &grant, policy, rows).unwrap();
    let mut proof = grant.to_vec();
    proof.extend(miner.sign(&message).unwrap().to_nbe().unwrap());
    let ledger = parent.ledger();
    let score =
        verify_mining_score_rows(ledger, ledger, net, &prefix, &proof, policy, rows).unwrap();
    // Compact Filing 1: block, result and the ListProof of the named row.
    let mut filing = 1u16.encode_to_vec();
    score.block_id(0).encode(&mut filing);
    result.encode(&mut filing);
    ListProof::build(&leaves, index as u64)
        .unwrap()
        .encode(&mut filing);
    let target = MinedSibling {
        score,
        nonce: 0,
        tips: vec![],
        improvement,
        migration,
        draw: [0; 32],
        before: [10; 32],
        after: [11; 32],
    };
    FoundingSibling {
        terms,
        parent,
        context,
        target,
        filing,
    }
}

#[test]
fn founding_single_comparison_filings_use_the_founding_width() {
    let money = nacre_rules::SafetyMoney::default();
    // Production founds on policy 3 (1008 rows), tiny on policy 2 (1552).
    // Each names its kind 26 row b+2: 1002 of 1008 and 1546 of 1552.
    for (table, width, other, row) in [
        (
            nacre_rules::ParameterTable::founding(money).unwrap(),
            1008,
            1552,
            1002,
        ),
        (
            nacre_rules::ParameterTable::founding_tiny(money).unwrap(),
            1552,
            1008,
            1546,
        ),
    ] {
        let migration = ScoreRows {
            migration: true,
            ..ScoreRows::regular(width, 0)
        };
        let repair = ScoreRows::regular(width, 1);
        // A measured migration (comparison 0) and a standalone repair
        // (comparison 1, zero reward) each name that row.
        for (rows, kind) in [(migration, true), (repair, false)] {
            let terms = founding_filing(&table, rows, kind, false, row)
                .unwrap_or_else(|| panic!("founding width {width} migration {kind}"));
            assert_eq!(
                (terms.reporter_credit, terms.principal_burn),
                (12_500_000, 37_500_000)
            );
            // Improvement issuance would require a larger bond than the
            // signed one; a migration never carries it.
            assert_eq!(founding_filing(&table, rows, kind, true, row), None);
        }
        // The historical migration width, the other policy's width and two
        // comparisons are refused for a single-comparison founding sibling.
        let historical = ScoreRows {
            migration: true,
            ..ScoreRows::regular(1544, 0)
        };
        assert_eq!(founding_filing(&table, historical, true, false, 1543), None);
        let other = ScoreRows {
            migration: true,
            ..ScoreRows::regular(other, 0)
        };
        assert_eq!(founding_filing(&table, other, true, false, 1000), None);
        assert_eq!(
            founding_filing(&table, ScoreRows::regular(width, 2), false, false, row),
            None
        );
    }
}

/// The founding production migration sibling whose kind 26 row 1002 the
/// reporter disputes, with the reporter's session key 0 under `grant`.
fn session_sibling(grant: Option<crate::SessionGrant>) -> FoundingSibling {
    let table = nacre_rules::ParameterTable::founding(nacre_rules::SafetyMoney::default()).unwrap();
    let rows = ScoreRows {
        migration: true,
        ..ScoreRows::regular(1008, 0)
    };
    founding_sibling(&table, rows, true, false, 1002, grant)
}

fn session_key() -> HybridSecretKey {
    HybridSecretKey::from_seeds(&[21; 32], &[22; 32]).unwrap()
}

fn claim_grant(actions: u64, expiry: u64, limit: u128) -> crate::SessionGrant {
    crate::SessionGrant {
        key: Box::new(session_key().public_key().unwrap()),
        co_key: None,
        expiry_height: expiry,
        max_per_day: nacre_codec::List::new(vec![crate::AssetLimit {
            asset: [0; 32],
            limit,
        }])
        .unwrap(),
        recipients: Some(nacre_codec::SortedSet::new(vec![]).unwrap()),
        actions,
        lane: 2,
        calls: nacre_codec::SortedSet::new(vec![]).unwrap(),
    }
}

/// A Tx 3 sole 55 from the reporter under `signer` at the sibling height.
fn filing_tx(founding: &FoundingSibling, signer: Signer) -> Vec<u8> {
    let net = Net::new(1, 0).unwrap();
    let policy = founding.terms.authority_policy();
    let session = matches!(signer, Signer::Session { .. });
    let mut core = 3u16.encode_to_vec();
    net.network_id().encode(&mut core);
    net.fork_id().encode(&mut core);
    TxSender {
        participant: TxParticipant {
            account: REPORTER,
            lane: if session { 2 } else { 0 },
            nonce: 0,
            initial: None,
        },
        signer,
    }
    .encode_with_caps(policy.caps, &mut core)
    .unwrap();
    1u128.encode(&mut core);
    0u128.encode(&mut core);
    500_000u64.encode(&mut core);
    FOUNDING_HEIGHT.encode(&mut core);
    core.extend([0, 1, 55]);
    core.extend(&founding.filing);
    core.push(0);
    let message = crate::AccountSigningContext::from_transaction_core(
        net,
        SigningPurpose::Tx,
        SigningPurpose::Tx.signer_role(),
        REPORTER,
        &core,
        policy,
    )
    .unwrap()
    .message()
    .clone();
    let key = if session {
        session_key()
    } else {
        HybridSecretKey::from_seeds(&[4; 32], &[5; 32]).unwrap()
    };
    let mut wire = 3u16.encode_to_vec();
    wire.extend(&core);
    Proof::new(vec![key.sign(&message).unwrap()])
        .unwrap()
        .encode(&mut wire);
    wire.push(0);
    wire
}

/// Include and settle the filing. Return the inclusion error, or the
/// outcome, the reporter's immature credit and the ring debit.
fn session_filing(
    founding: FoundingSibling,
    signer: Signer,
) -> Result<(Outcome, Option<LedgerLeaf>, u128), SettlementError> {
    let net = Net::new(1, 0).unwrap();
    let wire = filing_tx(&founding, signer);
    let policy = founding.terms.authority_policy();
    let tx = SignedTx::read(&mut Reader::new(&wire), policy).unwrap();
    let remaining = |ledger: &Ledger| {
        ledger.session(REPORTER, 0).unwrap().map_or(0, |entry| {
            entry.remaining(FOUNDING_HEIGHT, [0; 32]).unwrap()
        })
    };
    let before = remaining(founding.parent.ledger());
    let mut journal = founding
        .parent
        .begin_height(&founding.terms, founding.context)
        .unwrap();
    journal.include_transaction(&tx.request(net, 1))?;
    journal.execute_filing(
        &mut WrongRow(Some(founding.target), founding.terms),
        &founding.terms,
    )?;
    let credit = journal
        .ledger()
        .get(&LedgerKey::ImmatureCredit {
            unlock: FOUNDING_HEIGHT + founding.terms.mining.maturity,
            account: REPORTER,
        })
        .unwrap();
    Ok((
        journal.receipts()[0].outcome,
        credit,
        before - remaining(journal.ledger()),
    ))
}

#[test]
fn founding_session_files_the_score_claim_and_its_account_collects() {
    let deposit = session_sibling(None).terms.score_deposit;
    let limit = 10 * deposit;
    let founding = session_sibling(Some(claim_grant(
        1 << crate::SCORE_CLAIM,
        FOUNDING_HEIGHT + 10,
        limit,
    )));
    let (outcome, credit, debit) = session_filing(founding, Signer::Session { key_id: 0 }).unwrap();
    assert_eq!(outcome, Outcome::Success);
    // The filing sender is the only collector, even with an empty
    // recipient list: the session chooses no payee.
    assert_eq!(
        credit,
        Some(LedgerLeaf::ImmatureCredit(crate::ImmatureCredit {
            amount: 12_500_000
        }))
    );
    // The escrowed deposit and the fee both count on the session ring.
    assert!(debit > deposit, "{debit} {deposit}");

    // The Master filing of the same claim is unchanged.
    let founding = session_sibling(None);
    let (outcome, credit, _) = session_filing(founding, Signer::Master).unwrap();
    assert_eq!(outcome, Outcome::Success);
    assert!(credit.is_some());
}

#[test]
fn founding_score_claim_refuses_sessions_without_the_bit_or_allowance() {
    let deposit = session_sibling(None).terms.score_deposit;
    let session = Signer::Session { key_id: 0 };
    // A session without the bit cannot file.
    let founding = session_sibling(Some(claim_grant(
        1 << 0,
        FOUNDING_HEIGHT + 10,
        10 * deposit,
    )));
    assert_eq!(
        session_filing(founding, session.clone()).unwrap_err(),
        SettlementError::Ledger(Error::InvalidValue("session lane or action permission"))
    );
    // An expired session cannot file.
    let founding = session_sibling(Some(claim_grant(
        1 << crate::SCORE_CLAIM,
        FOUNDING_HEIGHT,
        10 * deposit,
    )));
    assert_eq!(
        session_filing(founding, session.clone()).unwrap_err(),
        SettlementError::Ledger(Error::InvalidValue("session expired"))
    );
    // A revoked session cannot file.
    let mut founding = session_sibling(Some(claim_grant(
        1 << crate::SCORE_CLAIM,
        FOUNDING_HEIGHT + 10,
        10 * deposit,
    )));
    // Tag 4 deletes the entry and returns its deposit to the depositor.
    let mut ledger = founding.parent.ledger().clone();
    let entry = ledger.session(REPORTER, 0).unwrap().unwrap();
    ledger.delete_session(REPORTER, 0).unwrap();
    let mut body = ledger.account(REPORTER).unwrap().unwrap();
    body.session_count = 0;
    body.balance += entry.deposit;
    body.locked_deposit -= entry.deposit;
    ledger.update_account(REPORTER, body).unwrap();
    founding.parent = SettledLedger::from_state(
        FOUNDING_HEIGHT - 1,
        12_959,
        SettlementState {
            ledger: ledger.root(),
            ..*founding.parent.state()
        },
        ledger,
    )
    .unwrap();
    assert_eq!(
        session_filing(founding, session.clone()).unwrap_err(),
        SettlementError::Ledger(Error::InvalidValue("missing session grant"))
    );
    // A ring that holds the fee but not the deposit gives status 1 before
    // scoring, with no collection.
    let founding = session_sibling(Some(claim_grant(
        1 << crate::SCORE_CLAIM,
        FOUNDING_HEIGHT + 10,
        deposit,
    )));
    let (outcome, credit, debit) = session_filing(founding, session).unwrap();
    assert_eq!(outcome, Outcome::Reverted(0));
    assert_eq!(credit, None);
    assert!(debit < deposit);
}
