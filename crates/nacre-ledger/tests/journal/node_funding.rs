//! Funding through settlement: the selected block version in the signed
//! prefix, trusted R and m + n, backing at P and after Tx, tips and losses.
use super::*;
use crate::{
    Account, AuthRule, LedgerKey, LedgerLeaf, MiningGrantEntry, Proof, SCORE_PREFIX_BYTES,
    SigningContext, TransactionRequest, score_signing_message, verify_mining_score,
    verify_mining_score_rows,
};
use nacre_codec::{Encode, SortedSet, Versioned, merkle_root};
use nacre_crypto::{HybridSecretKey, SigningMessage, SigningPurpose};
use nacre_rewards::BLOCK_PAY;
use nacre_rules::{MAX_ROWS, ParameterRow, ParameterTable, grants::GrantEvent};

const A: Hash = *include_bytes!("../fixtures/authority/a-account.bin");
const B: Hash = *include_bytes!("../fixtures/authority/b-account.bin");
const C: Hash = *include_bytes!("../fixtures/authority/c-account.bin");
const Z: Hash = [0; 32];
const P: Hash = [31; 32];
const BASE: Hash = [33; 32];
const GRANT: Hash = [12; 32];
/// Launch r=1: 1544 stored plus 496 short and 64 retrieval jobs.
const WIDE: u64 = 2104;

fn net() -> Net {
    Net::new(1, 0).unwrap()
}

fn key(seed: u8) -> HybridSecretKey {
    HybridSecretKey::from_seeds(&[seed; 32], &[seed + 1; 32]).unwrap()
}

fn terms(active: bool) -> SettlementParameters {
    let table = if active {
        ParameterTable::active()
    } else {
        ParameterTable::default()
    };
    SettlementParameters::from_checked_table(&table.encode_to_vec()).unwrap()
}

/// A, B and C as in the journal fixtures, B with a grant of `limit`.
fn snapshot(height: u64, improvements: u64, limit: u128) -> SettledLedger {
    let mut ledger = Ledger::new();
    // B funds the grant beside a spendable balance above any lock here.
    for (account, balance, seed) in [(A, 10_000_000, 1), (B, 100_000_000 + limit, 3), (C, 0, 5)] {
        let mut body = Account::with_balance(balance);
        body.auth = Some(AuthRule::Single(Box::new(key(seed).public_key().unwrap())));
        ledger
            .insert(
                LedgerKey::Account(account),
                LedgerLeaf::Account(Box::new(body)),
            )
            .unwrap();
    }
    if limit > 0 {
        let rate = terms(false).authority_policy().deposit_rate;
        ledger
            .open_mining_grant(B, GRANT, &key(13).public_key().unwrap(), limit, rate)
            .unwrap();
    }
    let state = SettlementState {
        ledger: ledger.root(),
        minimum: 1,
        supply: 110_000_000 + limit,
        epoch_supply: 0,
        tail: false,
        base_rate: 1,
        upgrade: Z,
    };
    SettledLedger::from_state(height, improvements, state, ledger).unwrap()
}

fn context(kind: BlockKind) -> BlockContext {
    BlockContext {
        net: net(),
        genesis: Z,
        parent: P,
        pool: BASE,
        kind,
    }
}

fn attempt(start: u64) -> TrainingAttempt {
    TrainingAttempt {
        net: net(),
        anchor: P,
        start,
        trial: 0,
    }
}

fn award(seed: u8, author: Hash, gain: u64) -> AcceptedAward {
    AcceptedAward {
        commit: [seed; 32],
        author,
        gain,
        bounty: None,
    }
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

/// A landing whose openings were verified; the edits and rows are out of scope.
fn landing<'a>(
    parent: &'a SettledLedger,
    active: bool,
    awards: &[AcceptedAward],
) -> HeightJournal<'a> {
    let kind = BlockKind::Improvement {
        attempt: attempt(parent.height() - 16),
        start_root: parent.ledger().root(),
    };
    let mut j = parent.begin_height(&terms(active), context(kind)).unwrap();
    j.opened
        .extend(awards.iter().map(|a| (a.commit, a.author, a.bounty)));
    j
}

fn template(
    j: &HeightJournal<'_>,
    input: HeightClose<'_>,
    backed: bool,
    items: u64,
) -> ScoreTemplate {
    let roots = j.transaction_roots();
    let grant = backed.then_some(GRANT);
    ScoreTemplate {
        version: j.block_version(),
        network: 1,
        fork: 0,
        genesis: Z,
        height: j.height(),
        parent: P,
        time_ms: 1,
        work: 1,
        producer: input.producer,
        rules: Z,
        parameters: j.terms.hash(),
        pool: BASE,
        guards: Z,
        model: input.model,
        // A short grant has no backed State; its proof must fail anyway.
        state: j
            .preview_state_with_mining(input, grant)
            .map_or([0; 32], |state| state.hash()),
        tx_count: roots.count,
        tx_root: roots.transactions,
        witness_root: roots.witnesses,
        receipt_root: roots.receipts,
        item_count: items,
        item_root: if items == 0 {
            merkle_root(&[] as &[Hash])
        } else {
            [77; 32]
        },
        gain: input.gain,
        last_target: 17180,
        improvements: j.improvements,
        body_id: [88; 32],
        package_bytes: 7,
        part_root: [0; 32],
        bond: if backed {
            j.score_bond(input.producer).unwrap()
        } else {
            0
        },
    }
}

fn mining_proof(message: &SigningMessage) -> Vec<u8> {
    [
        GRANT.to_vec(),
        key(13).sign(message).unwrap().to_nbe().unwrap(),
    ]
    .concat()
}

/// Sign and verify through the producer and validator entry points.
fn attest(
    parent: &Ledger,
    post: &Ledger,
    t: &ScoreTemplate,
    policy: AuthorityPolicy,
    rows: ScoreRows,
) -> Result<(Vec<u8>, ScoreAttestation), Error> {
    let prefix = t.encode_to_vec();
    let proof = mining_proof(&score_signing_message(
        net(),
        &prefix,
        &GRANT,
        policy,
        rows,
    )?);
    let checked = verify_mining_score_rows(parent, post, net(), &prefix, &proof, policy, rows)?;
    Ok((proof, checked))
}

fn grant_of(ledger: &Ledger) -> (u128, u128) {
    let grant = ledger.mining_grant(B).unwrap().unwrap();
    (grant.free, grant.locked)
}

#[test]
fn active_terms_select_v7_and_the_v6_adapters_refuse_them() {
    let (old, new) = (terms(false), terms(true));
    assert_eq!((old.block_version(), new.block_version()), (6, 7));
    assert!(new.is_active() && !old.is_active());
    assert_ne!(old.hash(), new.hash());
    assert_eq!(old.mining, new.mining);
    // Only the paired selectors exist: flag without version is mixed.
    let mixed: Vec<_> = ParameterTable::default()
        .rows()
        .iter()
        .cloned()
        .map(|mut row: ParameterRow| {
            if (row.file, row.name.as_str()) == (5, "OutcomeEnabled") {
                row.value = 1;
            }
            row
        })
        .collect();
    let mixed = Versioned::<_, 1>(SortedSet::<_, MAX_ROWS>::new(mixed).unwrap()).encode_to_vec();
    assert_eq!(
        SettlementParameters::from_checked_table(&mixed).unwrap_err(),
        Error::InvalidValue("unsupported settlement parameters")
    );

    let parent = snapshot(107, 1, 2_000_000);
    let kind = BlockKind::Ordinary(attempt(100));
    for active in [false, true] {
        let j = parent.begin_height(&terms(active), context(kind)).unwrap();
        let input = closing(&[]);
        let header = template(&j, input, false, 0);
        assert_eq!(header.version, if active { 7 } else { 6 });
        assert_eq!(j.score_rows(STORED_ROWS).unwrap(), ScoreRows::NONE);
        assert!(j.score_rows(WIDE).is_err());
        // No rows: zero bond, no proof, empty root under both columns.
        let mut bonded = header.clone();
        bonded.bond = 1;
        assert!(
            j.clone()
                .close_with_rows(input, &bonded, None, 0, STORED_ROWS)
                .is_err()
        );
        let mut rows = header.clone();
        rows.item_count = STORED_ROWS;
        assert!(
            j.clone()
                .close_with_rows(input, &rows, None, 0, STORED_ROWS)
                .is_err()
        );
        assert!(
            j.clone()
                .close_with_rows(input, &header, None, 0, WIDE)
                .is_err()
        );
        let mut other = header.clone();
        other.version = if active { 6 } else { 7 };
        assert!(
            j.clone()
                .close_with_rows(input, &other, None, 0, STORED_ROWS)
                .is_err()
        );
        let legacy = j.clone().close(input, &header, None, 0);
        if active {
            assert_eq!(
                legacy.unwrap_err(),
                SettlementError::Ledger(Error::InvalidValue(
                    "active settlement needs trusted rows"
                ))
            );
        } else {
            assert_eq!(legacy.unwrap().bond, 0);
        }
        let closed = j
            .close_with_rows(input, &header, None, 0, STORED_ROWS)
            .unwrap();
        assert_eq!(
            (closed.bond, grant_of(closed.settled.ledger())),
            (0, (2_000_000, 0))
        );
    }
}

#[test]
fn backed_migration_signs_the_selected_version_with_r_1544() {
    let parent = snapshot(107, 1, 60_000_000);
    for active in [false, true] {
        let terms = terms(active);
        let policy = terms.authority_policy();
        let j = parent
            .begin_height(&terms, context(BlockKind::Activation { migration: true }))
            .unwrap();
        let input = closing(&[]);
        assert_eq!(j.score_rows(STORED_ROWS).unwrap(), ScoreRows::MIGRATION);
        assert!(j.score_rows(WIDE).is_err());
        // Migration: reward zero, so required is twice BlockPay.
        assert_eq!(j.score_bond(B).unwrap(), 2 * BLOCK_PAY);
        let header = template(&j, input, true, STORED_ROWS);
        let (_, signed) = attest(
            parent.ledger(),
            j.ledger(),
            &header,
            policy,
            ScoreRows::MIGRATION,
        )
        .unwrap();
        // The other column's prefix and the other selector are both refused.
        let other_policy = terms_policy(!active);
        assert!(
            attest(
                parent.ledger(),
                j.ledger(),
                &header,
                other_policy,
                ScoreRows::MIGRATION
            )
            .is_err()
        );
        let mut swapped = header.clone();
        swapped.version = if active { 6 } else { 7 };
        assert!(
            attest(
                parent.ledger(),
                j.ledger(),
                &swapped,
                policy,
                ScoreRows::MIGRATION
            )
            .is_err()
        );
        // Wrong R or two pairs for one executed migration. A consistent but
        // wrong context can sign, but settlement rebinds m and R=1544.
        for (rows, items) in [
            (ScoreRows::regular(WIDE, 1), WIDE),
            (ScoreRows::regular(STORED_ROWS, 2), 2 * STORED_ROWS),
        ] {
            let mut t = header.clone();
            t.item_count = items;
            match attest(parent.ledger(), j.ledger(), &t, policy, rows) {
                Ok((_, wrong)) => {
                    assert!(active || rows.rows_per_comparison == STORED_ROWS);
                    for trusted in [rows.rows_per_comparison, STORED_ROWS] {
                        assert!(
                            j.clone()
                                .close_with_rows(input, &t, Some(&wrong), 0, trusted)
                                .is_err()
                        );
                    }
                }
                Err(_) => assert!(!active && rows.rows_per_comparison == WIDE),
            }
        }
        assert!(
            j.clone()
                .close_with_rows(input, &header, Some(&signed), 0, WIDE)
                .is_err()
        );
        let closed = j
            .close_with_rows(input, &header, Some(&signed), 0, STORED_ROWS)
            .unwrap();
        assert_eq!(closed.bond, 2 * BLOCK_PAY);
        assert_eq!(
            grant_of(closed.settled.ledger()),
            (60_000_000 - 2 * BLOCK_PAY, 2 * BLOCK_PAY)
        );
    }
}

fn terms_policy(active: bool) -> AuthorityPolicy {
    terms(active).authority_policy()
}

#[test]
fn wide_landing_binds_trusted_r_and_pairs_and_only_the_nonce_reuses_a_proof() {
    let parent = snapshot(107, 1, 60_000_000);
    let awards = [award(1, A, 6000), award(5, C, 18000)];
    let input = closing(&awards);
    let j = landing(&parent, true, &awards);
    let rows = j.score_rows(WIDE).unwrap();
    assert_eq!(rows, ScoreRows::regular(WIDE, 2));
    // Second improvement: 2 x (BlockPay + 771604) with no tips.
    assert_eq!(j.score_bond(B).unwrap(), 2 * (BLOCK_PAY + 771_604));
    let header = template(&j, input, true, 2 * WIDE);
    let policy = terms_policy(true);
    for (claimed, trusted) in [
        (2 * WIDE - 1, rows),
        (2 * WIDE + 1, rows),
        (WIDE, rows),
        (2 * WIDE, ScoreRows::regular(WIDE, 1)),
        (2 * WIDE, ScoreRows::regular(WIDE - 1, 2)),
    ] {
        let mut t = header.clone();
        t.item_count = claimed;
        assert_eq!(
            attest(parent.ledger(), j.ledger(), &t, policy, trusted).unwrap_err(),
            Error::InvalidValue("mining score rows")
        );
    }
    // One pair of 4208 rows is consistent with the count, but not with the
    // landing's R and openings, so settlement refuses it.
    let (_, doubled) = attest(
        parent.ledger(),
        j.ledger(),
        &header,
        policy,
        ScoreRows::regular(2 * WIDE, 1),
    )
    .unwrap();
    for trusted in [WIDE, 2 * WIDE] {
        assert!(
            j.clone()
                .close_with_rows(input, &header, Some(&doubled), 0, trusted)
                .is_err()
        );
    }
    // Policy 0 cannot carry wide rows, and its adapter cannot see R.
    assert!(
        attest(
            parent.ledger(),
            j.ledger(),
            &header,
            terms_policy(false),
            rows
        )
        .is_err()
    );
    let (proof, signed) = attest(parent.ledger(), j.ledger(), &header, policy, rows).unwrap();
    let prefix = header.encode_to_vec();
    assert_eq!(prefix.len(), SCORE_PREFIX_BYTES);
    assert_eq!(&prefix[..2], &[7, 0]);
    assert!(
        verify_mining_score(parent.ledger(), j.ledger(), net(), &prefix, &proof, policy).is_err()
    );
    // The same proof serves every nonce, and nothing else.
    let ids: Vec<_> = (0..3).map(|nonce| signed.block_id(nonce)).collect();
    assert!(ids[0] != ids[1] && ids[1] != ids[2]);
    for change in 0..4 {
        let mut t = header.clone();
        match change {
            0 => t.gain += 1,
            1 => t.part_root[0] ^= 1,
            2 => t.time_ms += 1,
            _ => t.package_bytes += 1,
        }
        assert_eq!(
            verify_mining_score_rows(
                parent.ledger(),
                j.ledger(),
                net(),
                &t.encode_to_vec(),
                &proof,
                policy,
                rows
            )
            .unwrap_err(),
            Error::InvalidValue("mining signature"),
            "{change}"
        );
    }
    // Same purpose string and digest rule. Only the signed bytes changed.
    let legacy = SigningMessage::from_digest(
        net(),
        SigningPurpose::ScoreAttest,
        &SigningPurpose::ScoreAttest.hash_unsigned_core(&[prefix.as_slice(), &GRANT].concat()),
    );
    assert_eq!(
        score_signing_message(net(), &prefix, &GRANT, policy, rows).unwrap(),
        legacy
    );
    // Settlement rebinds R and m + n from the openings.
    for trusted in [WIDE - 1, WIDE + 1, STORED_ROWS] {
        assert!(
            j.clone()
                .close_with_rows(input, &header, Some(&signed), 1, trusted)
                .is_err()
        );
    }
    let one = [awards[0]];
    assert!(
        landing(&parent, true, &one)
            .close_with_rows(closing(&one), &header, Some(&signed), 1, WIDE)
            .is_err()
    );
    let closed = j
        .clone()
        .close_with_rows(input, &header, Some(&signed), 2, WIDE)
        .unwrap();
    let bond = 2 * (BLOCK_PAY + 771_604);
    assert_eq!(closed.bond, bond);
    assert_eq!(grant_of(closed.settled.ledger()), (60_000_000 - bond, bond));
    // A filing against this exact block in the same height blocks reuse.
    let mut filed = j.clone();
    filed.filed_against = Some(signed.block_id(2));
    assert!(
        filed
            .close_with_rows(input, &header, Some(&signed), 2, WIDE)
            .is_err()
    );
    // Keyless at zero bond: settlement still binds R x (m + n).
    let keyless = template(&j, input, false, 2 * WIDE);
    assert!(
        j.clone()
            .close_with_rows(input, &keyless, Some(&signed), 0, WIDE)
            .is_err()
    );
    assert_eq!(
        j.close_with_rows(input, &keyless, None, 0, WIDE)
            .unwrap()
            .bond,
        0
    );
}

#[test]
fn principal_owner_epoch_and_grant_are_checked_at_p_and_after_tx() {
    let policy = terms_policy(true);
    let awards = [award(1, A, 6000)];
    let input = closing(&awards);
    let rows = ScoreRows::regular(WIDE, 1);
    let required = 2 * (BLOCK_PAY + 771_604);
    for limit in [required - 1, required, required + 1] {
        let parent = snapshot(107, 1, limit);
        let j = landing(&parent, true, &awards);
        let header = template(&j, input, true, WIDE);
        assert_eq!(header.bond, required);
        let result = attest(parent.ledger(), j.ledger(), &header, policy, rows);
        assert_eq!(result.is_ok(), limit >= required, "{limit}");
    }
    let parent = snapshot(107, 1, required);
    let j = landing(&parent, true, &awards);
    let header = template(&j, input, true, WIDE);
    let check = |p: &Ledger, post: &Ledger| attest(p, post, &header, policy, rows).map(|_| ());
    let (p, post) = (parent.ledger(), j.ledger());
    assert!(check(p, post).is_ok());
    // A same-height collected loss or revocation in Tx, one unit short,
    // another grant ID, or a changed limit; each also as a stale P.
    let lost = edit_grant(post, |g| g.free -= 1);
    let revoked = edit_grant(post, |g| g.revoked = true);
    let other = edit_grant(post, |g| g.id = [13; 32]);
    let relimited = edit_grant(post, |g| g.limit += 1);
    for stale in [&lost, &revoked, &other, &relimited] {
        assert!(check(p, stale).is_err());
        assert!(check(stale, post).is_err());
    }
    // Owner epoch moved by a rotation before P or in this block's Tx.
    assert!(check(p, &rotate(post)).is_err());
    assert!(check(&rotate(p), post).is_err());
    // Created only in this block's Tx, or closed in it.
    let mut absent = p.clone();
    absent.close_mining_grant(B, GRANT).unwrap();
    assert_eq!(
        check(&absent, post).unwrap_err(),
        Error::InvalidValue("missing parent grant")
    );
    assert_eq!(
        check(p, &absent).unwrap_err(),
        Error::InvalidValue("missing post-Tx grant")
    );
    // Another producer has no grant: an owner mismatch.
    let mut theirs = header.clone();
    theirs.producer = A;
    assert!(attest(p, post, &theirs, policy, rows).is_err());

    // P is the parent before height-start returns: a lock returning at h
    // still counts against P, even though the post-Tx grant is whole.
    for spare in [0, 1] {
        let base = snapshot(107, 1, required + spare);
        let mut ledger = base.ledger().clone();
        let mut g = ledger.mining_grant(B).unwrap().unwrap();
        let event = GrantEvent {
            due: 108,
            owner: B,
            grant_id: GRANT,
            amount: 1,
        };
        g.free -= event.amount;
        g.locked += event.amount;
        ledger.lock_mining_grant(g, event).unwrap();
        let mut state = base.state().clone();
        state.ledger = ledger.root();
        let locked = SettledLedger::from_state(107, 1, state, ledger).unwrap();
        let j = landing(&locked, true, &awards);
        assert_eq!(grant_of(j.ledger()), (required + spare, 0));
        let header = template(&j, input, true, WIDE);
        let result = attest(locked.ledger(), j.ledger(), &header, policy, rows);
        assert_eq!(result.is_ok(), spare == 1, "{spare}");
        // A stale attestation from another post-Tx snapshot cannot close.
        if let Ok((_, signed)) = result {
            let mut moved = j.clone();
            moved.ledger.debit(A, 1).unwrap();
            moved.burned += 1;
            assert!(
                moved
                    .close_with_rows(input, &header, Some(&signed), 0, WIDE)
                    .is_err()
            );
            let closed = j
                .close_with_rows(input, &header, Some(&signed), 0, WIDE)
                .unwrap();
            assert_eq!(grant_of(closed.settled.ledger()), (spare, required));
        }
    }
}

fn edit_grant(base: &Ledger, change: impl Fn(&mut MiningGrantEntry)) -> Ledger {
    let mut ledger = base.clone();
    let mut entry = ledger.mining_grant(B).unwrap().unwrap();
    change(&mut entry);
    ledger.write_mining_grant(B, entry).unwrap();
    ledger
}

fn rotate(base: &Ledger) -> Ledger {
    let mut ledger = base.clone();
    let mut owner = ledger.account(B).unwrap().unwrap();
    owner.auth_epoch += 1;
    ledger.update_account(B, owner).unwrap();
    ledger
}

fn transfer(j: &mut HeightJournal<'_>, tip: u128) {
    let mut core = vec![1, 0, 1, 0, 0, 0, 0, 0, 0, 0];
    A.encode(&mut core);
    0u16.encode(&mut core);
    0u64.encode(&mut core);
    core.extend([0, 0]);
    1u128.encode(&mut core);
    tip.encode(&mut core);
    400_000u64.encode(&mut core);
    j.height().encode(&mut core);
    core.extend([0, 1, 0]);
    C.encode(&mut core);
    Z.encode(&mut core);
    100u128.encode(&mut core);
    core.push(0);
    let purpose = SigningPurpose::Tx;
    let ctx = SigningContext::from_core(net(), purpose, purpose.signer_role(), &core).unwrap();
    let proof = Proof::new(vec![key(1).sign(ctx.message()).unwrap()]).unwrap();
    j.include_transaction(&TransactionRequest {
        net: net(),
        core: &core,
        sender_proof: &proof,
        payer_proof: None,
        base_rate: 1,
    })
    .unwrap();
    j.apply_transaction_effects(346_128, |ledger, _, _| {
        let mut a = ledger.account(A)?.unwrap();
        let mut c = ledger.account(C)?.unwrap();
        a.balance -= 100;
        c.balance += 100;
        ledger.update_account(A, a)?;
        ledger.update_account(C, c)
    })
    .unwrap();
    j.finish_work(346_128).unwrap();
}

#[test]
fn bond_uses_actual_tips_and_the_grant_never_the_wallet() {
    // First improvement: reward 385802, tips 14198 reach exactly 1000000.
    let awards = [award(1, A, 6000)];
    let input = closing(&awards);
    let limit = 2 * (BLOCK_PAY + 385_802 + 14_198);
    for (tip, limit, ok) in [
        (14_197, limit, true),
        (14_198, limit, true),
        (14_199, limit, false),
        (14_199, limit + 2, true),
    ] {
        let parent = snapshot(107, 0, limit);
        let mut j = landing(&parent, false, &awards);
        transfer(&mut j, tip);
        let required = j.score_bond(B).unwrap();
        assert_eq!(required, 2 * (BLOCK_PAY + 385_802 + tip));
        let header = template(&j, input, true, STORED_ROWS);
        let policy = terms_policy(false);
        let rows = ScoreRows::regular(STORED_ROWS, 1);
        let result = attest(parent.ledger(), j.ledger(), &header, policy, rows);
        assert_eq!(result.is_ok(), ok, "{tip} {limit}");
        // The producer's spendable balance never backs a short grant.
        assert!(parent.ledger().spendable(B).unwrap() > required);
        let Ok((_, signed)) = result else { continue };
        // A bond for other tips is a different template and a wrong bond.
        for wrong in [required - 2, required + 2] {
            let mut t = header.clone();
            t.bond = wrong;
            assert!(
                j.clone()
                    .close_with_rows(input, &t, Some(&signed), 0, STORED_ROWS)
                    .is_err()
            );
        }
        let legacy = j.clone().close(input, &header, Some(&signed), 0).unwrap();
        let closed = j
            .close_with_rows(input, &header, Some(&signed), 0, STORED_ROWS)
            .unwrap();
        assert_eq!(closed.settled.state(), legacy.settled.state());
        assert_eq!((closed.bond, closed.tips), (required, tip));
        assert_eq!(
            grant_of(closed.settled.ledger()),
            (limit - required, required)
        );
    }
}
