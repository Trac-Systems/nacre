use super::super::*;
use crate::{
    BlockVersion, HeaderEnvelope, ScoreAuthority,
    node::policy1::{
        filing::{Form, Target},
        row::RowLayout,
    },
};
use nacre_codec::{ListProof, merkle_root};
use nacre_ledger::{
    AccountSigningContext, CompactFiling, DisputeChecks, MinedSibling, SettlementError,
    score_signing_message,
};
use nacre_rules::{
    grants::{STORED_ROWS, ScoreRows},
    outcome::{Plan, Registry, Schedule},
};

const PRODUCER: Hash = [73; 32];
const PARENT: Hash = [75; 32];
const GENESIS: Hash = [76; 32];
const DRAW: Hash = [77; 32];
const BEFORE: Hash = [78; 32];
const AFTER: Hash = [79; 32];
const ZERO: Hash = [0; 32];
const HEIGHT: u64 = 101;
const FREE: u128 = 100_000_000;

fn schedule(scale: u32, level: u8) -> Schedule {
    let mut families = Registry::launch().families().to_vec();
    for family in &mut families {
        family.enabled = true;
    }
    let registry = Registry::new(families).unwrap();
    Plan::new(&registry, scale, vec![level; 32])
        .unwrap()
        .schedule(&registry)
        .unwrap()
}

fn compact(block: Hash, result: Hash, path: &ListProof) -> Vec<u8> {
    [&[1, 0][..], &block, &result, &path.encode_to_vec()].concat()
}

fn path_wire(index: u64, count: u64, depth: u8) -> Vec<u8> {
    let mut wire = vec![1, 0];
    wire.extend([1; 64]);
    1u16.encode(&mut wire);
    index.encode(&mut wire);
    count.encode(&mut wire);
    depth.encode(&mut wire);
    wire.resize(85 + usize::from(depth) * 32, 0);
    wire
}

#[test]
fn compact_preflight_checks_count_index_and_exact_promoted_depth() {
    let launch = schedule(1, 0);
    assert_eq!(launch.rows(), 2104);
    for (count, index, valid) in [
        (0, 0, false),
        (1544, 0, false),
        (2103, 0, false),
        (2104, 0, true),
        (2105, 0, false),
        (4207, 0, false),
        (4208, 2103, true),
        (4208, 2104, true),
        (4208, 4207, true),
        (4209, 0, false),
    ] {
        let leaves = vec![ZERO; count as usize];
        let path = if count == 0 {
            path_wire(0, 0, 0)
        } else {
            compact([1; 32], [2; 32], &ListProof::build(&leaves, index).unwrap())
        };
        let filing = CompactFiling::decode_exact(&path).unwrap();
        let target = Target::new(filing, None, Form::Regular(&launch));
        assert_eq!(target.is_ok(), valid, "count {count}, index {index}");
        if let Ok(target) = target {
            assert_eq!(target.index(), index);
            assert_eq!(
                (target.comparison, target.position),
                (1 + index / 2104, index % 2104)
            );
        }
    }

    let leaves = vec![ZERO; 2104];
    for index in [0, 2102, 2103] {
        let depth = ListProof::build(&leaves, index).unwrap().siblings().len() as u8;
        if index != 0 {
            assert!(depth < 12);
        }
        for supplied in [depth - 1, depth, depth + 1] {
            let raw = path_wire(index, 2104, supplied);
            let filing = CompactFiling::decode_exact(&raw).unwrap();
            assert_eq!(
                Target::new(filing, None, Form::Regular(&launch)).is_ok(),
                supplied == depth
            );
            assert!(Target::new(filing, Some(filing.block), Form::Regular(&launch)).is_err());
        }
    }
    let tail_depth = ListProof::build(&leaves, 2103).unwrap().siblings().len() as u8;
    for index in [2103, 2104, 2105, u64::MAX] {
        let raw = path_wire(index, 2104, tail_depth);
        let filing = CompactFiling::decode_exact(&raw).unwrap();
        assert_eq!(
            Target::new(filing, None, Form::Regular(&launch)).is_ok(),
            index == 2103
        );
    }
    let mut wrong_version = path_wire(0, 2104, 12);
    for version in [0, 1, 2] {
        wrong_version[66] = version;
        assert_eq!(
            CompactFiling::decode_exact(&wrong_version).is_ok(),
            version == 1
        );
    }
    let mut nonminimal = path_wire(0, 2104, 12);
    nonminimal.splice(84..85, [0x8c, 0]);
    assert!(CompactFiling::decode_exact(&nonminimal).is_err());
}

#[test]
fn compact_preflight_migration_is_exactly_one_stored_comparison() {
    let zero = schedule(0, 7);
    for count in [1543, 1544, 1545, 3088] {
        let leaves = vec![ZERO; count];
        let path = ListProof::build(&leaves, count as u64 - 1).unwrap();
        let raw = compact([1; 32], [2; 32], &path);
        let filing = CompactFiling::decode_exact(&raw).unwrap();
        let migration = Target::new(filing, None, Form::Migration);
        assert_eq!(migration.is_ok(), count == 1544);
        if let Ok(target) = migration {
            assert_eq!((target.comparison, target.position), (0, 1543));
        }
        let regular = Target::new(filing, None, Form::Regular(&zero));
        assert_eq!(regular.is_ok(), count == 1544 || count == 3088);
        if let Ok(target) = regular {
            assert_eq!(
                (target.comparison, target.position),
                (count as u64 / 1544, 1543)
            );
        }
    }
}

fn active_terms() -> SettlementParameters {
    SettlementParameters::from_checked_table(&ParameterTable::active().encode_to_vec()).unwrap()
}

fn header(
    terms: SettlementParameters,
    leaves: &[Hash],
    rows: ScoreRows,
    bond: u128,
    grant: Hash,
) -> HeaderEnvelope {
    let no_ids: [Hash; 0] = [];
    let empty = merkle_root(&no_ids);
    let mut header = BlockHeader {
        network: net().network_id(),
        fork: net().fork_id(),
        genesis: GENESIS,
        height: HEIGHT,
        parent: PARENT,
        time_ms: HEIGHT * 2000,
        work: 1,
        producer: PRODUCER,
        rules: ZERO,
        parameters: terms.hash(),
        pool: ZERO,
        guards: ZERO,
        model: AFTER,
        state: ZERO,
        tx_count: 0,
        tx_root: empty,
        witness_root: empty,
        receipt_root: empty,
        item_count: leaves.len() as u64,
        item_root: merkle_root(leaves),
        gain: if rows.migration { 0 } else { 17180 },
        last_target: 17180,
        improvements: u64::from(!rows.migration),
        body_id: ZERO,
        package_bytes: 800_000,
        part_root: ZERO,
        bond,
        score_auth: None,
        nonce: 0,
    };
    if bond != 0 {
        let raw = HeaderEnvelope::new(BlockVersion::Active, header.clone()).encode_to_vec();
        let message = score_signing_message(
            net(),
            &raw[..crate::HEADER_PREFIX_BYTES],
            &grant,
            terms.authority_policy(),
            rows,
        )
        .unwrap();
        let mut proof = grant.to_vec();
        proof.extend(mining_key().sign(&message).unwrap().to_nbe().unwrap());
        header.score_auth = Some(ScoreAuthority::new(proof).unwrap());
    }
    HeaderEnvelope::new(BlockVersion::Active, header)
}

fn mining_key() -> HybridSecretKey {
    HybridSecretKey::from_seeds(&[12; 32], &[13; 32]).unwrap()
}

fn parent(epoch: u64, free: u128) -> SettledLedger {
    let mut ledger = Ledger::new();
    for id in [SENDER, PRODUCER] {
        let mut account = Account::with_balance(FREE + 10_000_000);
        account.auth = Some(AuthRule::Single(Box::new(key().public_key().unwrap())));
        ledger
            .insert(
                LedgerKey::Account(id),
                LedgerLeaf::Account(Box::new(account)),
            )
            .unwrap();
    }
    let mut state = nacre_ledger::SettlementState {
        ledger: ledger.root(),
        supply: ledger.outstanding().unwrap(),
        minimum: 1,
        upgrade: ZERO,
        base_rate: 1,
        epoch_supply: 0,
        tail: false,
    };
    let terms = active_terms();
    let parent = SettledLedger::from_state(HEIGHT - 2, 1, state.clone(), ledger).unwrap();
    let mut setup = parent.begin_height(&terms, block(HEIGHT - 1)).unwrap();
    let mut action = vec![42];
    action.extend(mining_key().public_key().unwrap().to_nbe());
    free.encode(&mut action);
    let signed = signed_native(terms, PRODUCER, &action, 0, 500_000, HEIGHT - 1);
    let signed = SignedTx::read(&mut Reader::new(&signed), terms.authority_policy()).unwrap();
    setup
        .include_transaction(&signed.request(net(), 1))
        .unwrap();
    setup.execute_mining_grant().unwrap();
    assert_eq!(setup.receipts()[0].outcome, Outcome::Success);
    let mut ledger = setup.ledger().clone();
    let mut owner = ledger.account(PRODUCER).unwrap().unwrap();
    owner.auth_epoch = epoch;
    ledger.update_account(PRODUCER, owner).unwrap();
    state.ledger = ledger.root();
    state.supply = ledger.outstanding().unwrap();
    SettledLedger::from_state(HEIGHT - 1, 1, state, ledger).unwrap()
}

fn result_id(row: &[u8]) -> Hash {
    h(
        HashContext::ExamResult,
        &[&[3, 0][..], &DRAW, &BEFORE, &AFTER, row].concat(),
    )
}

#[test]
fn compact_backing_uses_parent_grant_and_migration_exposure() {
    let terms = active_terms();
    let launch = schedule(1, 0);
    for (form, rows, count) in [
        (Form::Regular(&launch), ScoreRows::regular(2104, 1), 2104),
        (Form::Migration, ScoreRows::MIGRATION, STORED_ROWS),
    ] {
        let ledger = parent(0, FREE);
        let reward = if rows.migration {
            0
        } else {
            ledger.next_improvement_subsidy().unwrap()
        };
        let required = terms.mining.required(reward, 0).unwrap();
        let leaves = vec![ZERO; count as usize];
        let path = ListProof::build(&leaves, 0).unwrap();
        let backing = ledger.ledger().mining_grant(PRODUCER).unwrap().unwrap();
        for bond in [0, required - 1, required, required + 1] {
            let header = header(terms, &leaves, rows, bond, backing.id);
            let raw = header.encode_to_vec();
            let filing = compact(header.id(), ZERO, &path);
            let target =
                Target::new(CompactFiling::decode_exact(&filing).unwrap(), None, form).unwrap();
            let check = |ledger: &SettledLedger| {
                target.verify_backing(ledger, net(), &header, &raw, terms, &[])
            };
            assert_eq!(check(&ledger).is_ok(), bond == required);
            if bond == required {
                assert!(check(&parent(1, FREE)).is_err());
                let mut wrong_copy = raw.clone();
                *wrong_copy.last_mut().unwrap() ^= 1;
                assert!(matches!(
                    target.verify_backing(&ledger, net(), &header, &wrong_copy, terms, &[]),
                    Err(Failure::Pending)
                ));
            }
        }
        for free in [required - 1, required, required + 1] {
            let ledger = parent(0, free);
            let grant = ledger.ledger().mining_grant(PRODUCER).unwrap().unwrap();
            let envelope = header(terms, &leaves, rows, required, grant.id);
            let wire = compact(envelope.id(), ZERO, &path);
            let target =
                Target::new(CompactFiling::decode_exact(&wire).unwrap(), None, form).unwrap();
            assert_eq!(
                target
                    .verify_backing(
                        &ledger,
                        net(),
                        &envelope,
                        &envelope.encode_to_vec(),
                        terms,
                        &[]
                    )
                    .is_ok(),
                free >= required
            );
        }
    }
}

#[test]
fn compact_preflight_binds_a_long_actual_row() {
    let schedule = schedule(2, 7);
    let layout = RowLayout::new(BlockVersion::Active, Some(&schedule), &[0; 1544]).unwrap();
    let position = schedule.rows() - 1;
    let history = vec![154842; 128 * 126];
    let mut row = Vec::new();
    layout
        .write_row(&mut row, 1, position, [(0, &[]); 2], [&history; 2])
        .unwrap();
    assert!(row.len() > 65536);
    let result = result_id(&row);
    let mut leaves = vec![ZERO; schedule.rows() as usize];
    leaves[position as usize] = result;
    let rows = ScoreRows::regular(schedule.rows(), 1);
    let header = header(active_terms(), &leaves, rows, 0, ZERO);
    let path = ListProof::build(&leaves, position).unwrap();
    let wire = compact(header.id(), result, &path);
    let filing = CompactFiling::decode_exact(&wire).unwrap();
    let target = Target::new(filing, None, Form::Regular(&schedule)).unwrap();
    let checked = layout.read_exact_row(&row, 1, position).unwrap();
    target
        .check_row(checked, DRAW, BEFORE, AFTER, header.fields())
        .unwrap();

    let wrong = compact(header.id(), ZERO, &path);
    let wrong = CompactFiling::decode_exact(&wrong).unwrap();
    let wrong = Target::new(wrong, None, Form::Regular(&schedule)).unwrap();
    assert!(
        wrong
            .check_row(checked, DRAW, BEFORE, AFTER, header.fields())
            .is_err()
    );
    assert!(
        target
            .check_row(checked, DRAW, AFTER, BEFORE, header.fields())
            .is_err()
    );
    let last_token = row.len() - 4;
    row[last_token] ^= 1;
    let changed = layout.read_exact_row(&row, 1, position).unwrap();
    assert!(
        target
            .check_row(changed, DRAW, BEFORE, AFTER, header.fields())
            .is_err()
    );
}

fn signed_compact(
    terms: SettlementParameters,
    filing: &[u8],
    nonce: u64,
    unit_limit: u64,
) -> Vec<u8> {
    signed_native(
        terms,
        SENDER,
        &[&[55][..], filing].concat(),
        nonce,
        unit_limit,
        HEIGHT,
    )
}

fn signed_native(
    terms: SettlementParameters,
    actor: Hash,
    action: &[u8],
    nonce: u64,
    unit_limit: u64,
    height: u64,
) -> Vec<u8> {
    let policy = terms.authority_policy();
    let mut core = vec![2, 0];
    net().network_id().encode(&mut core);
    net().fork_id().encode(&mut core);
    actor.encode(&mut core);
    0u16.encode(&mut core);
    nonce.encode(&mut core);
    core.extend([0, 0]);
    1u128.encode(&mut core);
    0u128.encode(&mut core);
    unit_limit.encode(&mut core);
    height.encode(&mut core);
    core.extend([0, 1]);
    core.extend(action);
    core.push(0);
    let purpose = SigningPurpose::Tx;
    let context = AccountSigningContext::from_transaction_core(
        net(),
        purpose,
        purpose.signer_role(),
        actor,
        &core,
        policy,
    )
    .unwrap();
    let mut signed = vec![2, 0];
    signed.extend(core);
    Proof::new(vec![key().sign(context.message()).unwrap()])
        .unwrap()
        .encode(&mut signed);
    signed.push(0);
    signed
}

fn block(height: u64) -> BlockContext {
    BlockContext {
        net: net(),
        genesis: GENESIS,
        parent: PARENT,
        pool: ZERO,
        kind: BlockKind::Ordinary(nacre_ledger::TrainingAttempt {
            net: net(),
            anchor: PARENT,
            start: height,
            trial: 0,
        }),
    }
}

struct Checks<'a> {
    terms: SettlementParameters,
    parent: &'a SettledLedger,
    schedule: &'a Schedule,
    header: &'a HeaderEnvelope,
    row: &'a [u8],
    available: bool,
    unequal: bool,
    loads: usize,
    scores: usize,
}

impl DisputeChecks for Checks<'_> {
    fn resolve(&mut self, _: &[u8]) -> std::result::Result<Option<MinedSibling>, Error> {
        panic!("compact filing used the historical resolver")
    }

    fn resolve_compact(
        &mut self,
        filing: CompactFiling<'_>,
        _: &ListProof,
    ) -> std::result::Result<Option<MinedSibling>, SettlementError> {
        let Ok(target) = Target::new(filing, None, Form::Regular(self.schedule)) else {
            return Ok(None);
        };
        self.loads += 1;
        let score = target.verify_backing(
            self.parent,
            net(),
            self.header,
            &self.header.encode_to_vec(),
            self.terms,
            &[],
        );
        let score = match score {
            Ok(score) => score,
            Err(Failure::Pending) => return Err(Error::InvalidValue("missing-data").into()),
            Err(_) => return Ok(None),
        };
        if !self.available {
            return Err(Error::InvalidValue("missing-data").into());
        }
        let layout = RowLayout::new(BlockVersion::Active, Some(self.schedule), &[0; 1544]).unwrap();
        let row = layout.read_exact_row(self.row, target.comparison, target.position)?;
        if target
            .check_row(row, DRAW, BEFORE, AFTER, self.header.fields())
            .is_err()
        {
            return Ok(None);
        }
        Ok(Some(MinedSibling {
            score,
            nonce: self.header.fields().nonce,
            tips: vec![],
            improvement: true,
            migration: false,
            draw: DRAW,
            before: BEFORE,
            after: AFTER,
        }))
    }

    fn mismatch(&mut self, _: &MinedSibling, _: &[u8]) -> std::result::Result<bool, Error> {
        self.scores += 1;
        Ok(self.unequal)
    }
}

#[test]
fn compact_dispatch_preflights_both_bills_and_preserves_a_pending_inclusion() {
    let terms = active_terms();
    let policy = terms.authority_policy();
    let parent = parent(0, FREE);
    let schedule = schedule(1, 0);
    let layout = RowLayout::new(BlockVersion::Active, Some(&schedule), &[0; 1544]).unwrap();
    let mut row = Vec::new();
    layout
        .write_row(&mut row, 1, 0, [(0, &[]); 2], [&[]; 2])
        .unwrap();
    let result = result_id(&row);
    let mut leaves = vec![ZERO; 2104];
    leaves[0] = result;
    let bond = terms
        .mining
        .required(parent.next_improvement_subsidy().unwrap(), 0)
        .unwrap();
    let grant = parent.ledger().mining_grant(PRODUCER).unwrap().unwrap();
    let envelope = header(terms, &leaves, ScoreRows::regular(2104, 1), bond, grant.id);
    let path = ListProof::build(&leaves, 0).unwrap();
    let filing = compact(envelope.id(), result, &path);
    assert_eq!(filing.len(), 469);
    let signed = signed_compact(terms, &filing, 0, 212_768);
    assert_eq!(signed.len(), 3953);
    let block = block(HEIGHT);
    for (limit, unequal, available, outcome, units, loads, scores) in [
        (65247, false, true, Outcome::Exhausted(0), 65247, 0, 0),
        (65248, false, true, Outcome::Exhausted(0), 65248, 1, 0),
        (65249, false, true, Outcome::Exhausted(0), 65249, 1, 0),
        (212767, false, true, Outcome::Exhausted(0), 212767, 1, 0),
        (212768, false, false, Outcome::Success, 208800, 2, 1),
        (212769, true, true, Outcome::Success, 212768, 1, 1),
    ] {
        let signed = signed_compact(terms, &filing, 0, limit);
        let tx = SignedTx::read(&mut Reader::new(&signed), policy).unwrap();
        let mut journal = parent.begin_height(&terms, block).unwrap();
        let authority = journal.include_transaction(&tx.request(net(), 1)).unwrap();
        assert_eq!(authority.intrinsic() + 1000, 65248);
        let mut checks = Checks {
            terms,
            parent: &parent,
            schedule: &schedule,
            header: &envelope,
            row: &row,
            available,
            unequal,
            loads: 0,
            scores: 0,
        };
        if !available {
            let prior = journal.ledger().root();
            assert_eq!(
                journal.execute_filing(&mut checks, &terms),
                Err(Error::InvalidValue("missing-data").into())
            );
            assert_eq!(journal.ledger().root(), prior);
            assert!(journal.receipts().is_empty());
            checks.available = true;
        }
        journal.execute_filing(&mut checks, &terms).unwrap();
        assert_eq!((checks.loads, checks.scores), (loads, scores));
        let receipt = &journal.receipts()[0];
        assert_eq!((receipt.outcome, receipt.units), (outcome, units));
        let expected_free = if unequal { FREE - bond } else { FREE };
        assert_eq!(
            journal
                .ledger()
                .mining_grant(PRODUCER)
                .unwrap()
                .unwrap()
                .free,
            expected_free
        );

        let next = signed_compact(terms, &filing, 1, 400000);
        let next = SignedTx::read(&mut Reader::new(&next), policy).unwrap();
        assert_eq!(
            journal
                .include_transaction(&next.request(net(), 1))
                .unwrap_err(),
            Error::InvalidValue("transaction order").into()
        );
    }

    for (count, depth, loads) in [(2103, 12, 0), (2104, 11, 0), (2104, 12, 1), (2105, 12, 0)] {
        let mut invalid = path_wire(0, count, depth);
        invalid[2..34].copy_from_slice(&envelope.id());
        let signed = signed_compact(terms, &invalid, 0, 400000);
        let tx = SignedTx::read(&mut Reader::new(&signed), policy).unwrap();
        let mut journal = parent.begin_height(&terms, block).unwrap();
        let authority = journal.include_transaction(&tx.request(net(), 1)).unwrap();
        let mut checks = Checks {
            terms,
            parent: &parent,
            schedule: &schedule,
            header: &envelope,
            row: &row,
            available: true,
            unequal: true,
            loads: 0,
            scores: 0,
        };
        journal.execute_filing(&mut checks, &terms).unwrap();
        assert_eq!((checks.loads, checks.scores), (loads, 0));
        let receipt = &journal.receipts()[0];
        assert_eq!(
            (receipt.outcome, receipt.units),
            (Outcome::Reverted(0), authority.intrinsic() + 1000)
        );
    }
}
