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
    const HEIGHT: u64 = 13_000;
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
    let journal = parent.begin_height(&terms, context).unwrap();
    journal
        .filing_preflight(journal.ledger(), reporter, 1000, &target, &filing, terms)
        .unwrap()
        .map(|preflight| preflight.terms)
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
