use super::super::*;
use crate::{
    BlockVersion, HeaderEnvelope,
    node::{
        body::{BodyBounds, BodyPrefix, check_sibling_transactions},
        policy1::{
            filing::{Form as TargetForm, Target},
            row::RowLayout,
            sibling::{Form, Framed},
        },
    },
};
use nacre_codec::{List, ListProof, VarU64, exam::QUOTAS, merkle_root};
use nacre_ledger::CompactFiling;
use nacre_rules::{
    capacity::WireLimits,
    outcome::{Plan, Registry, Schedule},
    trials::TrainingVersion,
};

const ORDINALS: [u32; 1544] = [4; 1544];
const AFTER: Hash = [12; 32];
const PART_BYTES: usize = 1_048_576;

/// Alters one encoded row in place.
type Alter = fn(&mut Vec<u8>);
/// Selects one wire limit.
type Limit = fn(&mut WireLimits) -> &mut u128;

struct FixtureBody {
    raw: Vec<u8>,
    header: BlockHeader,
    payloads: BTreeMap<Hash, Vec<u8>>,
    /// Detached payload bytes in acceptance order, for rebinding the package.
    detached: Vec<u8>,
    /// Body offset of the first row of each comparison.
    comparisons: Vec<usize>,
    ids: Vec<Hash>,
    before: Hash,
    draw: Hash,
}

impl FixtureBody {
    /// Recommit the header to the current body bytes, as a producer that
    /// mined the altered body would.
    fn rebind(&mut self) {
        self.header.body_id = h(HashContext::BlockBody, &self.raw);
        self.header.package_bytes = (self.raw.len() + self.detached.len()) as u64;
        let package = [&self.raw[..], &self.detached].concat();
        self.header.part_root = merkle_root(&package.chunks(PART_BYTES).collect::<Vec<_>>());
    }
}

fn launch() -> Schedule {
    let registry = Registry::new(
        Registry::launch()
            .families()
            .iter()
            .copied()
            .map(|mut family| {
                family.enabled = true;
                family
            })
            .collect(),
    )
    .unwrap();
    Plan::new(&registry, 1, vec![0; 32])
        .unwrap()
        .schedule(&registry)
        .unwrap()
}

fn rules() -> Rules {
    let mut rules = Rules::new(&ParameterTable::private_tiny()).unwrap();
    rules.terms =
        SettlementParameters::from_checked_table(&ParameterTable::active().encode_to_vec())
            .unwrap();
    rules
}

fn bounds(rules: &Rules, max_edits: u64) -> BodyBounds {
    let effective = Exponents {
        score: 5,
        ..Exponents::default()
    };
    let live = rules.order.capacity().wire_limits(effective, []);
    BodyBounds {
        live,
        landing: Some(live),
        max_edits,
        migration: false,
    }
}

fn blob<'a>(r: &mut Reader<'a>) -> &'a [u8] {
    let len = VarU64::decode(r).unwrap().0;
    r.take(len as usize).unwrap()
}

fn body(
    rules: &Rules,
    schedule: &Schedule,
    edits: u64,
    transactions: &[Vec<u8>],
    alter_last: impl FnOnce(&mut Vec<u8>),
) -> FixtureBody {
    let last = (edits, schedule.rows() - 1);
    let mut alter_last = Some(alter_last);
    body_with(rules, schedule, edits, transactions, |at, row| {
        if at == last {
            alter_last.take().unwrap()(row);
        }
    })
}

/// Build a rebound v7 body. `alter` sees every encoded row with its
/// (comparison, position) before the result ID is taken.
fn body_with(
    rules: &Rules,
    schedule: &Schedule,
    edits: u64,
    transactions: &[Vec<u8>],
    mut alter: impl FnMut((u64, u64), &mut Vec<u8>),
) -> FixtureBody {
    let mut fixture = parity_section(2);
    let mut header = BlockHeader::decode_exact(blob(&mut fixture)).unwrap();
    let before = header.model;
    Hash::decode(&mut fixture).unwrap();
    List::<u64, 1544>::decode(&mut fixture).unwrap();
    let original = blob(&mut fixture);
    let (prefix, items, _) = BodyPrefix::read(
        original,
        &header,
        rules,
        &BTreeMap::new(),
        &bounds(rules, edits),
        BlockVersion::Prepared,
    )
    .unwrap();
    let improvement = prefix.improvement.unwrap();
    let draw = improvement.draw;
    let first = &improvement.edits[0];
    let opening_at = first.core.as_ptr() as usize - original.as_ptr() as usize;
    let accepted_end = original.len() - items.remaining();
    let authority = &original[opening_at + first.core.len()..accepted_end - 56];
    let root_at = opening_at - 33;

    let mut raw = vec![7, 0, 0];
    VarU64(transactions.len() as u64).encode(&mut raw);
    raw.extend(transactions.iter().flatten());
    raw.extend_from_slice(&original[4..root_at]);
    merkle_root(&vec![first.opening.commit; edits as usize]).encode(&mut raw);
    VarU64(edits).encode(&mut raw);
    let mut payloads = BTreeMap::new();
    let mut detached = Vec::new();
    for edit in 0..edits {
        // The suffix deliberately repeats an enrollment and supplies opaque
        // bytes. Neither that eligibility nor edit application belongs here.
        let payload = vec![u8::from(edit != 0); 13];
        let payload_id = h(HashContext::EditPayload, &payload);
        detached.extend_from_slice(&payload);
        let mut opening = first.opening;
        opening.payload = payload_id;
        opening.length = payload.len() as u64;
        raw.extend(opening.wire_for(TrainingVersion::Active));
        raw.extend_from_slice(authority);
        raw.extend([0; 24]);
        AFTER.encode(&mut raw);
        payloads.insert(payload_id, payload);
    }
    header.item_count = edits * schedule.rows();
    VarU64(header.item_count).encode(&mut raw);
    let version = BlockVersion::Active;
    let layout = RowLayout::new(version, Some(schedule), &ORDINALS).unwrap();
    let first_guard = QUOTAS[..17].iter().map(|&q| u64::from(q)).sum();
    let mut ids = Vec::new();
    let mut comparisons = Vec::new();
    for comparison in 1..=edits {
        comparisons.push(raw.len());
        for position in 0..schedule.rows() {
            let at = raw.len();
            let kind9: u64 = QUOTAS[..9].iter().map(|&q| u64::from(q)).sum();
            let kind10 = kind9 + u64::from(QUOTAS[9]);
            let kind15: u64 = QUOTAS[..15].iter().map(|&q| u64::from(q)).sum();
            let kind16 = kind15 + u64::from(QUOTAS[15]);
            let count = if (kind16..first_guard).contains(&position) {
                2
            } else {
                usize::from(
                    (kind9..kind10).contains(&position) || (kind15..kind16).contains(&position),
                )
            };
            let ids_at_position: &[u32] = if position == schedule.rows() - 2 {
                &[154842, 0]
            } else if position >= first_guard {
                &[154842][..]
            } else {
                &[][..]
            };
            layout
                .write_row(
                    &mut raw,
                    comparison,
                    position,
                    [(0, &[0; 2][..count]); 2],
                    [ids_at_position; 2],
                )
                .unwrap();
            let mut row = raw.split_off(at);
            alter((comparison, position), &mut row);
            raw.extend(row);
            let left = if comparison == 1 { before } else { AFTER };
            ids.push(h(
                HashContext::ExamResult,
                &[&[3, 0][..], &draw, &left, &AFTER, &raw[at..]].concat(),
            ));
        }
    }

    header.body_id = h(HashContext::BlockBody, &raw);
    header.item_root = merkle_root(&ids);
    header.package_bytes = (raw.len() + detached.len()) as u64;
    let package = [&raw[..], &detached].concat();
    header.part_root = merkle_root(&package.chunks(PART_BYTES).collect::<Vec<_>>());
    header.tx_count = transactions.len() as u32;
    // A transaction that does not frame leaves the roots over the rest. The
    // body then fails before any root is compared.
    let frames = transactions
        .iter()
        .filter_map(|bytes| {
            SignedTx::read(&mut Reader::new(bytes), rules.terms.authority_policy())
                .ok()
                .map(|tx| tx.sibling_frame(net(), header.height).unwrap())
        })
        .collect::<Vec<_>>();
    header.tx_root = merkle_root(&frames.iter().map(|frame| frame.id).collect::<Vec<_>>());
    header.witness_root =
        merkle_root(&frames.iter().map(|frame| frame.witness).collect::<Vec<_>>());
    FixtureBody {
        raw,
        header,
        payloads,
        detached,
        comparisons,
        ids,
        before,
        draw,
    }
}

fn frame<'a, 'b>(
    fixture: &'a FixtureBody,
    rules: &Rules,
    schedule: &'b Schedule,
    max_edits: u64,
) -> Result<Framed<'a, 'b>> {
    Framed::read(
        &fixture.raw,
        &fixture.header,
        rules,
        &BTreeMap::new(),
        bounds(rules, max_edits),
        Form::Regular(schedule),
        &fixture.payloads,
    )
}

#[test]
fn entire_suffix_is_authenticated_without_verdicts_or_eligibility() {
    let rules = rules();
    let schedule = launch();
    assert_eq!(schedule.rows(), 2104);
    let fixture = body(&rules, &schedule, 23, &[], |row| row[21..29].fill(0xff));
    let framed = frame(&fixture, &rules, &schedule, 23).unwrap();
    let mut looked_up = Vec::new();
    let header = &fixture.header;
    let claim = framed.check_rows(header, fixture.before, 0).unwrap();
    let parts = framed
        .check_package(header, |id| {
            looked_up.push(*id);
            fixture.payloads.get(id).map(Vec::as_slice)
        })
        .unwrap();
    assert!(parts > 1);
    assert_eq!(looked_up.len(), 2);

    let envelope = HeaderEnvelope::new(BlockVersion::Active, header.clone());
    let proof = ListProof::build(&fixture.ids, 0).unwrap();
    assert_eq!(proof.siblings().len(), 16);
    let compact = [
        &[1, 0][..],
        &envelope.id(),
        &fixture.ids[0],
        &proof.encode_to_vec(),
    ]
    .concat();
    let target = Target::new(
        CompactFiling::decode_exact(&compact).unwrap(),
        None,
        TargetForm::Regular(&schedule),
    )
    .unwrap();
    claim.check_commitment(&target, header).unwrap();
    let layout = RowLayout::new(BlockVersion::Active, Some(&schedule), &ORDINALS).unwrap();
    let item = claim
        .bind(&target, layout, fixture.draw, fixture.before, AFTER, header)
        .unwrap();
    assert_eq!((item.comparison, item.position), (1, 0));
    assert!(frame(&fixture, &rules, &schedule, 22).is_err());
    assert!(frame(&fixture, &rules, &schedule, 24).is_ok());

    let first = looked_up[0];
    assert!(matches!(
        framed.check_package(header, |id| (id == &first)
            .then(|| fixture.payloads[id].as_slice())),
        Err(Failure::Pending)
    ));
    let mut wrong = header.clone();
    wrong.part_root[0] ^= 1;
    assert!(matches!(
        framed.check_package(&wrong, |id| fixture.payloads.get(id).map(Vec::as_slice)),
        Err(Failure::Invalid("package parts root"))
    ));
    wrong = header.clone();
    wrong.item_root[0] ^= 1;
    assert!(matches!(
        framed.check_rows(&wrong, fixture.before, 0),
        Err(Failure::Invalid("sibling item root"))
    ));
    assert_eq!(
        framed
            .check_package(header, |id| fixture.payloads.get(id).map(Vec::as_slice))
            .unwrap(),
        parts
    );
}

#[test]
fn rebound_malformed_suffix_fails_framing() {
    let rules = rules();
    let schedule = launch();
    let cases: [(Alter, &str); 5] = [
        (|row: &mut Vec<u8>| row[8] ^= 1, "sibling item order"),
        (|row: &mut Vec<u8>| row[17] ^= 1, "sibling outcome location"),
        (|row: &mut Vec<u8>| row[29] = 1, "sibling item check count"),
        (
            |row: &mut Vec<u8>| row[39] = 0,
            "sibling item history count",
        ),
        (
            |row: &mut Vec<u8>| row.push(0),
            "sibling trailing row bytes",
        ),
    ];
    for (alter, reason) in cases {
        let fixture = body(&rules, &schedule, 2, &[], alter);
        let framed = frame(&fixture, &rules, &schedule, 2).unwrap();
        assert!(matches!(
            framed.check_rows(&fixture.header, fixture.before, 0),
            Err(Failure::Invalid(actual)) if actual == reason
        ));
    }
    let mut fixture = body(&rules, &schedule, 2, &[], |_| {});
    fixture.raw.pop();
    assert!(matches!(
        frame(&fixture, &rules, &schedule, 2),
        Err(Failure::Pending)
    ));
    fixture.header.body_id = h(HashContext::BlockBody, &fixture.raw);
    fixture.header.package_bytes -= 1;
    let framed = frame(&fixture, &rules, &schedule, 2).unwrap();
    assert!(matches!(
        framed.check_rows(&fixture.header, fixture.before, 0),
        Err(Failure::Encoding(_))
    ));
}

fn signed_action(rules: &Rules, height: u64, nonce: u64, tip: u128, action: &[u8]) -> Vec<u8> {
    signed_units(rules, height, nonce, tip, 400_000, action)
}

fn signed_units(
    rules: &Rules,
    height: u64,
    nonce: u64,
    tip: u128,
    units: u64,
    action: &[u8],
) -> Vec<u8> {
    use nacre_ledger::AccountSigningContext;

    let mut core = vec![2, 0];
    net().network_id().encode(&mut core);
    net().fork_id().encode(&mut core);
    SENDER.encode(&mut core);
    0u16.encode(&mut core);
    nonce.encode(&mut core);
    core.extend([0, 0]);
    1u128.encode(&mut core);
    tip.encode(&mut core);
    units.encode(&mut core);
    height.encode(&mut core);
    core.extend([0, 1]);
    core.extend(action);
    core.push(0);
    let purpose = SigningPurpose::Tx;
    let context = AccountSigningContext::from_transaction_core(
        net(),
        purpose,
        purpose.signer_role(),
        SENDER,
        &core,
        rules.terms.authority_policy(),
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

#[test]
fn nested_filing_and_execution_only_nonce_are_opaque_to_sibling_intake() {
    let rules = rules();
    let schedule = launch();
    let seed = body(&rules, &schedule, 1, &[], |_| {});
    let height = seed.header.height;
    let nested = [
        &[55, 1, 0][..],
        &[91; 32],
        &[92; 32],
        &ListProof::build(&[[92; 32]], 0).unwrap().encode_to_vec(),
    ]
    .concat();
    let first = signed_action(&rules, height, 0, 0, &nested);
    let failed =
        |nonce, tip| signed_action(&rules, height, nonce, tip, &[&[24][..], &[4; 32]].concat());
    let second = failed(400, 17);
    let third = failed(401, 27);
    // A unit limit above TxUnits fails only at inclusion (08 §5.1 item 4),
    // which the sibling stream excludes with the other state checks.
    let units = |nonce| {
        let settle = [&[24][..], &[4; 32]].concat();
        signed_units(
            &rules,
            height,
            nonce,
            0,
            nacre_ledger::TX_UNITS + 1,
            &settle,
        )
    };
    for (transactions, expected) in [
        (vec![first.clone(), second.clone(), third.clone()], Ok(44)),
        (vec![first.clone(), units(400), units(401)], Ok(0)),
        (
            vec![first.clone(), third, second.clone()],
            Err("sibling transaction order"),
        ),
        (
            vec![second.clone(), first.clone()],
            Err("sibling filing order"),
        ),
        (
            vec![first.clone(), first],
            Err("duplicate sibling transaction"),
        ),
    ] {
        let fixture = body(&rules, &schedule, 1, &transactions, |_| {});
        let framed = frame(&fixture, &rules, &schedule, 1).unwrap();
        let check = check_sibling_transactions(&framed.prefix.txs, &fixture.header, net());
        let tips = match expected {
            Err(expected) => {
                assert!(matches!(check, Err(Failure::Invalid(reason)) if reason == expected));
                continue;
            }
            Ok(tips) => tips,
        };
        check.unwrap();
        let sum = framed.prefix.txs.iter().map(|tx| tx.tip).sum::<u128>();
        assert_eq!(sum, tips);
        let mut wrong = fixture.header.clone();
        wrong.witness_root[0] ^= 1;
        assert!(matches!(
            check_sibling_transactions(&framed.prefix.txs, &wrong, net()),
            Err(Failure::Invalid("sibling transaction roots"))
        ));
        framed
            .check_rows(&fixture.header, fixture.before, 0)
            .unwrap();
        // The resolver only sees the edit payload, never the missing nested target.
        framed
            .check_package(&fixture.header, |id| Some(fixture.payloads[id].as_slice()))
            .unwrap();
    }
}

fn rebound_part_root(fixture: &FixtureBody, raw: &[u8], payload: &[u8]) -> Hash {
    assert_eq!(
        fixture.header.package_bytes,
        (raw.len() + payload.len()) as u64
    );
    merkle_root(&[&[raw, payload].concat()[..]])
}

#[test]
fn part_root_distinguishes_unavailable_copies_from_authenticated_id_conflicts() {
    let rules = rules();
    let schedule = launch();
    let mut fixture = body(&rules, &schedule, 1, &[], |_| {});
    let (&owner, payload) = fixture.payloads.first_key_value().unwrap();
    let mut damaged_payload = payload.clone();
    damaged_payload[0] ^= 1;
    let damaged_root = rebound_part_root(&fixture, &fixture.raw, &damaged_payload);
    let framed = frame(&fixture, &rules, &schedule, 1).unwrap();
    assert!(matches!(
        framed.check_package(&fixture.header, |_| Some(&damaged_payload)),
        Err(Failure::Pending)
    ));
    let mut conflicting_header = fixture.header.clone();
    conflicting_header.part_root = damaged_root;
    assert!(matches!(
        framed.check_package(&conflicting_header, |_| Some(&damaged_payload)),
        Err(Failure::Invalid("sibling payload ID"))
    ));

    let mut damaged_body = fixture.raw.clone();
    *damaged_body.last_mut().unwrap() ^= 1;
    let conflicting_root = rebound_part_root(&fixture, &damaged_body, payload);
    fixture.raw = damaged_body;
    assert!(matches!(
        frame(&fixture, &rules, &schedule, 1),
        Err(Failure::Pending)
    ));
    fixture.header.part_root = conflicting_root;
    assert!(matches!(
        frame(&fixture, &rules, &schedule, 1),
        Err(Failure::Invalid("sibling body ID"))
    ));
    fixture.payloads.remove(&owner);
    assert!(matches!(
        frame(&fixture, &rules, &schedule, 1),
        Err(Failure::Pending)
    ));

    // A wrong row count under part_root is a body byte like any
    // other. Only the prefix and openings fix the split. The Python
    // reference agrees (test_node_collection_input test_suffix_transport_fault_requires_a_commitment).
    let mut recount = body(&rules, &schedule, 1, &[], |_| {});
    let at = recount.comparisons[0] - 2;
    assert_eq!(recount.raw[at..at + 2], VarU64(2104).encode_to_vec());
    recount.raw[at..at + 2].copy_from_slice(&VarU64(2103).encode_to_vec());
    assert!(matches!(
        frame(&recount, &rules, &schedule, 1),
        Err(Failure::Pending)
    ));
    let stale = recount.header.body_id;
    recount.rebind();
    recount.header.body_id = stale;
    assert!(matches!(
        frame(&recount, &rules, &schedule, 1),
        Err(Failure::Invalid("sibling body ID"))
    ));
}

fn funded_grant(rules: &Rules, height: u64) -> SettledLedger {
    let mut ledger = Ledger::new();
    let mut account = Account::with_balance(100_000_000);
    account.auth = Some(AuthRule::Single(Box::new(key().public_key().unwrap())));
    ledger
        .insert(
            LedgerKey::Account(SENDER),
            LedgerLeaf::Account(Box::new(account)),
        )
        .unwrap();
    let mut state = nacre_ledger::SettlementState {
        ledger: ledger.root(),
        supply: ledger.outstanding().unwrap(),
        minimum: 1,
        upgrade: [0; 32],
        base_rate: 1,
        epoch_supply: 0,
        tail: false,
    };
    let parent = SettledLedger::from_state(height - 2, 1, state.clone(), ledger).unwrap();
    let mut journal = parent
        .begin_height(
            &rules.terms,
            BlockContext {
                net: net(),
                genesis: [76; 32],
                parent: [75; 32],
                pool: [0; 32],
                kind: BlockKind::Ordinary(nacre_ledger::TrainingAttempt {
                    net: net(),
                    anchor: [75; 32],
                    start: height - 1,
                    trial: 0,
                }),
            },
        )
        .unwrap();
    let signed = signed_action(
        rules,
        height - 1,
        0,
        0,
        &tiny_genesis::mining_grant_action(60_000_000),
    );
    let signed = SignedTx::read(&mut Reader::new(&signed), rules.terms.authority_policy()).unwrap();
    journal
        .include_transaction(&signed.request(net(), 1))
        .unwrap();
    journal.execute_mining_grant().unwrap();
    assert_eq!(journal.receipts()[0].outcome, Outcome::Success);
    let ledger = journal.ledger().clone();
    state.ledger = ledger.root();
    state.supply = ledger.outstanding().unwrap();
    SettledLedger::from_state(height - 1, 1, state, ledger).unwrap()
}

#[test]
fn exact_tip_liability_and_filing_path_precede_detached_lookup() {
    use crate::node::policy1::sibling::Backing;
    use nacre_ledger::score_signing_message;
    use nacre_rules::grants::ScoreRows;

    let rules = rules();
    let schedule = launch();
    let seed = body(&rules, &schedule, 1, &[], |_| {});
    let tips = 500_000;
    let tx = signed_action(
        &rules,
        seed.header.height,
        400,
        tips,
        &[&[24][..], &[4; 32]].concat(),
    );
    let mut fixture = body(&rules, &schedule, 1, &[tx], |_| {});
    let parent = funded_grant(&rules, fixture.header.height);
    let grant = parent.ledger().mining_grant(SENDER).unwrap().unwrap().id;
    let subsidy = parent.next_improvement_subsidy().unwrap();
    let required = rules.terms.mining.required(subsidy, tips).unwrap();
    let omitted = rules.terms.mining.required(subsidy, 0).unwrap();
    assert_ne!(required, omitted);

    for (bond, wrong_result, expected) in [
        (omitted, false, Some("filing liability")),
        (required - 1, false, Some("filing liability")),
        (required, true, Some("filing path")),
        (required, false, None),
        (required + 1, false, Some("filing liability")),
    ] {
        fixture.header.producer = SENDER;
        fixture.header.parameters = rules.terms.hash();
        fixture.header.bond = bond;
        let unsigned =
            HeaderEnvelope::new(BlockVersion::Active, fixture.header.clone()).encode_to_vec();
        let message = score_signing_message(
            net(),
            &unsigned[..crate::HEADER_PREFIX_BYTES],
            &grant,
            rules.terms.authority_policy(),
            ScoreRows::regular(schedule.rows(), 1),
        )
        .unwrap();
        let mut proof = grant.to_vec();
        proof.extend(
            tiny_genesis::mining_key()
                .sign(&message)
                .unwrap()
                .to_nbe()
                .unwrap(),
        );
        fixture.header.score_auth = Some(crate::ScoreAuthority::new(proof).unwrap());
        let envelope = HeaderEnvelope::new(BlockVersion::Active, fixture.header.clone());
        let path = ListProof::build(&fixture.ids, 0).unwrap().encode_to_vec();
        let result = if wrong_result {
            [0; 32]
        } else {
            fixture.ids[0]
        };
        let wire = [&[1, 0][..], &envelope.id(), &result, &path].concat();
        let target = Target::new(
            CompactFiling::decode_exact(&wire).unwrap(),
            None,
            TargetForm::Regular(&schedule),
        )
        .unwrap();
        let framed = frame(&fixture, &rules, &schedule, 1).unwrap();
        let bytes = envelope.encode_to_vec();
        let mut reads = 0;
        let authenticated = framed.authenticate(
            &target,
            envelope,
            &bytes,
            Backing {
                net: net(),
                ledger: &parent,
                terms: rules.terms,
                model: fixture.before,
            },
            |id| {
                reads += 1;
                fixture.payloads.get(id).map(Vec::as_slice)
            },
        );
        if let Some(expected) = expected {
            assert!(matches!(authenticated, Err(Failure::Invalid(reason)) if reason == expected));
            assert_eq!(reads, 0);
        } else {
            let checked = authenticated.unwrap();
            assert_eq!(checked.tips, [tips]);
            assert_eq!(checked.parts, 1);
            assert_eq!(reads, 1);
        }
    }
}

#[test]
fn executed_migration_uses_one_wide_comparison_at_zero() {
    let rules = rules();
    let registry = Registry::launch();
    let schedule = Plan::initial(&registry).schedule(&registry).unwrap();
    let fixture = body(&rules, &schedule, 1, &[], |_| {});
    let (_, mut reader, _) = BodyPrefix::read(
        &fixture.raw,
        &fixture.header,
        &rules,
        &BTreeMap::new(),
        &bounds(&rules, 1),
        BlockVersion::Active,
    )
    .unwrap();
    let count = VarU64::decode(&mut reader).unwrap().0;
    let layout = RowLayout::new(BlockVersion::Active, Some(&schedule), &ORDINALS).unwrap();
    let transition = [48; 32];
    let mut raw = vec![7, 0, 0, 0, 1];
    raw.extend(transition);
    raw.push(0);
    VarU64(count).encode(&mut raw);
    let mut ids = Vec::new();
    for position in 0..count {
        let start = raw.len();
        let row = layout.read_row(&mut reader, 1, position).unwrap();
        0u64.encode(&mut raw);
        raw.extend_from_slice(&row.raw[8..]);
        ids.push(h(
            HashContext::ExamResult,
            &[
                &[3, 0][..],
                &fixture.draw,
                &fixture.before,
                &AFTER,
                &raw[start..],
            ]
            .concat(),
        ));
    }
    let mut header = fixture.header;
    header.body_id = h(HashContext::BlockBody, &raw);
    header.item_root = merkle_root(&ids);
    header.package_bytes = raw.len() as u64;
    header.part_root = merkle_root(&[&raw]);
    let read = |transition, migration| {
        let mut bounds = bounds(&rules, 0);
        bounds.migration = migration;
        bounds.landing = None;
        Framed::read(
            &raw,
            &header,
            &rules,
            &BTreeMap::new(),
            bounds,
            Form::Migration {
                transition,
                draw: fixture.draw,
                candidate: AFTER,
            },
            &BTreeMap::new(),
        )
    };
    let framed = read(transition, true).unwrap();
    let claim = framed.check_rows(&header, fixture.before, 1543).unwrap();
    let envelope = HeaderEnvelope::new(BlockVersion::Active, header.clone());
    let proof = ListProof::build(&ids, 1543).unwrap();
    let compact = [
        &[1, 0][..],
        &envelope.id(),
        &ids[1543],
        &proof.encode_to_vec(),
    ]
    .concat();
    let target = Target::new(
        CompactFiling::decode_exact(&compact).unwrap(),
        None,
        TargetForm::Migration,
    )
    .unwrap();
    claim.check_commitment(&target, &header).unwrap();
    let row = claim
        .bind(
            &target,
            layout,
            fixture.draw,
            fixture.before,
            AFTER,
            &header,
        )
        .unwrap();
    assert_eq!((row.comparison, row.position), (0, 1543));
    assert_eq!(
        framed
            .check_package(&header, |_| panic!("migration payload lookup"))
            .unwrap(),
        1
    );
    assert!(matches!(
        read(transition, false),
        Err(Failure::Invalid("sibling migration form"))
    ));
    assert!(matches!(
        read([0; 32], true),
        Err(Failure::Invalid("sibling migration form"))
    ));

    // A wrong copy frames the transition's shape and
    // place, not its value. A changed hash or an absent transition of the
    // same length bound by part_root proves the stale body ID. The Python
    // reference agrees (test_node_collection_input test_scheduled_migration_counts_one_small_pair…).
    assert_eq!(raw[4..37], [&[1][..], &transition].concat());
    let mut changed = raw.clone();
    changed[5] ^= 1;
    let absent = [&raw[..4], &[0], &raw[37..], &[0; 32]].concat();
    let wrong = |copy: &[u8], header: &BlockHeader| {
        let mut bounds = bounds(&rules, 0);
        bounds.migration = true;
        bounds.landing = None;
        Framed::read(
            copy,
            header,
            &rules,
            &BTreeMap::new(),
            bounds,
            Form::Migration {
                transition,
                draw: fixture.draw,
                candidate: AFTER,
            },
            &BTreeMap::new(),
        )
        .err()
    };
    for copy in [&changed, &absent] {
        assert_eq!(copy.len(), raw.len());
        assert!(matches!(wrong(copy, &header), Some(Failure::Pending)));
        let mut rebound = header.clone();
        rebound.part_root = merkle_root(&[&copy[..]]);
        assert!(matches!(
            wrong(copy, &rebound),
            Some(Failure::Invalid("sibling body ID"))
        ));
    }
    // A transition beside an improvement or a bad option tag does not frame.
    let mut improving = changed.clone();
    improving[37] = 1;
    let mut tag = changed.clone();
    tag[4] = 2;
    for copy in [&improving, &tag] {
        let mut rebound = header.clone();
        rebound.part_root = merkle_root(&[&copy[..]]);
        assert!(matches!(wrong(copy, &rebound), Some(Failure::Pending)));
    }
}

fn target(fixture: &FixtureBody, schedule: &Schedule, index: u64) -> Target {
    let envelope = HeaderEnvelope::new(BlockVersion::Active, fixture.header.clone());
    let path = ListProof::build(&fixture.ids, index).unwrap();
    let compact = [
        &[1, 0][..],
        &envelope.id(),
        &fixture.ids[index as usize],
        &path.encode_to_vec(),
    ]
    .concat();
    Target::new(
        CompactFiling::decode_exact(&compact).unwrap(),
        None,
        TargetForm::Regular(schedule),
    )
    .unwrap()
}

fn first_of(kind: usize) -> u64 {
    QUOTAS[..kind].iter().map(|&q| u64::from(q)).sum()
}

#[test]
fn sibling_byte_envelope_is_inclusive() {
    let rules = rules();
    let schedule = launch();
    let fixture = body(&rules, &schedule, 2, &[], |_| {});
    let header_bytes = fixture.header.encoded_len() as u128;
    let payload = fixture.detached.len() as u128;
    assert_eq!(payload, 26);
    let field: [(Limit, u128, &str); 3] = [
        (
            |l| &mut l.body,
            fixture.raw.len() as u128,
            "sibling body bytes",
        ),
        (|l| &mut l.payload, payload, "landing package bytes"),
        (
            |l| &mut l.block,
            u128::from(fixture.header.package_bytes) + header_bytes,
            "block bytes",
        ),
    ];
    for (select, limit, reason) in field {
        for (value, valid) in [(limit - 1, false), (limit, true), (limit + 1, true)] {
            let mut bounds = bounds(&rules, 2);
            *select(&mut bounds.live) = value;
            bounds.landing = Some(bounds.live);
            let mut lookups = 0;
            let checked = Framed::read(
                &fixture.raw,
                &fixture.header,
                &rules,
                &BTreeMap::new(),
                bounds,
                Form::Regular(&schedule),
                &fixture.payloads,
            )
            .and_then(|framed| {
                framed.check_rows(&fixture.header, fixture.before, 0)?;
                framed.check_package(&fixture.header, |id| {
                    lookups += 1;
                    fixture.payloads.get(id).map(Vec::as_slice)
                })
            });
            if valid {
                assert_eq!(checked.unwrap(), 1, "{reason} at {value}");
                assert_eq!(lookups, 2);
            } else {
                assert!(
                    matches!(checked, Err(Failure::Invalid(actual)) if actual == reason),
                    "{reason} at {value}"
                );
                assert_eq!(lookups, 0);
            }
        }
    }
}

fn nested_filing(siblings: u64) -> Vec<u8> {
    let mut action = vec![55, 1, 0];
    action.extend([91; 32]);
    action.extend([92; 32]);
    action.extend([1, 0]);
    3u64.encode(&mut action);
    (1u64 << 63).encode(&mut action);
    VarU64(siblings).encode(&mut action);
    action.extend(vec![93; 32 * siblings as usize]);
    action
}

#[test]
fn nested_filings_are_bounded_typed_bytes_never_targets() {
    let rules = rules();
    let schedule = launch();
    let height = body(&rules, &schedule, 1, &[], |_| {}).header.height;
    // 66 + 19 + 32 x 64 = 2133, the largest compact filing. Its index,
    // count and depth are not checked and its target is never named.
    for (siblings, valid) in [(0, true), (63, true), (64, true), (65, false)] {
        let action = nested_filing(siblings);
        assert_eq!(action.len() - 1, 85 + 32 * siblings as usize);
        let fixture = body(
            &rules,
            &schedule,
            1,
            &[signed_action(&rules, height, 0, 0, &action)],
            |_| {},
        );
        let framed = frame(&fixture, &rules, &schedule, 1);
        if !valid {
            assert!(matches!(
                framed,
                Err(Failure::Encoding(nacre_codec::Error::LengthLimit {
                    length: 65,
                    max: 64
                }))
            ));
            continue;
        }
        let framed = framed.unwrap();
        check_sibling_transactions(&framed.prefix.txs, &fixture.header, net()).unwrap();
        framed
            .check_rows(&fixture.header, fixture.before, 0)
            .unwrap();
        let mut named = Vec::new();
        framed
            .check_package(&fixture.header, |id| {
                named.push(*id);
                Some(fixture.payloads[id].as_slice())
            })
            .unwrap();
        assert_eq!(named, fixture.payloads.keys().copied().collect::<Vec<_>>());
        assert!(!named.contains(&[91; 32]));
    }
}

#[test]
fn missing_suffix_stays_pending_until_mined_then_fails_framing() {
    let rules = rules();
    let schedule = launch();
    let full = body(&rules, &schedule, 2, &[], |_| {});
    let read = |raw: &[u8], header: &BlockHeader| {
        Framed::read(
            raw,
            header,
            &rules,
            &BTreeMap::new(),
            bounds(&rules, 2),
            Form::Regular(&schedule),
            &full.payloads,
        )
        .map(|_| ())
    };
    read(&full.raw, &full.header).unwrap();
    // Copies only: the signed body ID names the complete body.
    let short = &full.raw[..full.comparisons[1]];
    assert!(matches!(read(short, &full.header), Err(Failure::Pending)));
    let cut = &full.raw[..full.raw.len() - 1];
    assert!(matches!(read(cut, &full.header), Err(Failure::Pending)));
    // A body joined with its payloads matches the whole package and its part
    // root, but its own openings do not account for that length.
    let joined = [&full.raw[..], &full.detached].concat();
    assert_eq!(joined.len() as u64, full.header.package_bytes);
    assert_eq!(merkle_root(&[&joined[..]]), full.header.part_root);
    assert!(matches!(read(&joined, &full.header), Err(Failure::Pending)));

    // Mined without its last comparison, the body fails the row span.
    let mut mined = body(&rules, &schedule, 2, &[], |_| {});
    mined.raw.truncate(mined.comparisons[1]);
    mined.rebind();
    assert!(matches!(
        read(&mined.raw, &mined.header),
        Err(Failure::Invalid("sibling item span"))
    ));
    // These rows are at the minimum span, so one missing row fails it too.
    let mut mined = body(&rules, &schedule, 2, &[], |row| row.clear());
    mined.rebind();
    assert!(matches!(
        read(&mined.raw, &mined.header),
        Err(Failure::Invalid("sibling item span"))
    ));
    // Within the span, a scan that runs out of suffix bytes fails framing:
    // an early guard carries one more ID and the last row one fewer.
    let last = (2, schedule.rows() - 1);
    let mined = body_with(&rules, &schedule, 2, &[], |at, row| {
        if at == (1, first_of(17)) {
            row[39] = 2;
            row.splice(44..44, [0; 4]);
        } else if at == last {
            row.truncate(row.len() - 4);
        }
    });
    assert_eq!(mined.raw.len(), full.raw.len());
    let framed = frame(&mined, &rules, &schedule, 2).unwrap();
    assert!(matches!(
        framed.check_rows(&mined.header, mined.before, 0),
        Err(Failure::Encoding(_))
    ));
    // A count for one comparison under two edits fails the exact total.
    let mut mined = body(&rules, &schedule, 2, &[], |_| {});
    let at = mined.comparisons[0];
    assert_eq!(mined.raw[at - 2..at], VarU64(2 * 2104).encode_to_vec());
    mined.raw[at - 2..at].copy_from_slice(&VarU64(2104).encode_to_vec());
    for count in [2104, 2 * 2104] {
        mined.header.item_count = count;
        mined.rebind();
        assert!(matches!(
            read(&mined.raw, &mined.header),
            Err(Failure::Encoding(nacre_codec::Error::InvalidValue(
                "comparison row count"
            )))
        ));
    }
    // A nonminimal list count fails framing.
    let mut mined = body(&rules, &schedule, 2, &[], |_| {});
    let at = mined.comparisons[0];
    mined.raw.splice(at - 2..at, [0xf0, 0xa0, 0x00]);
    mined.rebind();
    assert!(matches!(
        read(&mined.raw, &mined.header),
        Err(Failure::Encoding(_))
    ));
}

#[test]
fn unrelated_row_semantics_are_skipped_but_the_claimed_row_is_checked() {
    let rules = rules();
    let schedule = launch();
    let layout = RowLayout::new(BlockVersion::Active, Some(&schedule), &ORDINALS).unwrap();
    let last = schedule.rows() - 1;
    // Each defect is legal framing with a wrong value. Position 1 is clean.
    let cases: [(u64, Alter); 5] = [
        (0, |row| row[21..29].fill(0xff)),
        (first_of(9), |row| row[30..38].fill(0xff)),
        (first_of(15), |row| {
            row[30..38].copy_from_slice(&7u64.to_le_bytes())
        }),
        (first_of(17), |row| row[40..44].fill(0xff)),
        (last, |row| row[21..29].copy_from_slice(&1u64.to_le_bytes())),
    ];
    for (position, alter) in cases {
        let fixture = body_with(&rules, &schedule, 1, &[], |at, row| {
            if at == (1, position) {
                alter(row);
            }
        });
        let framed = frame(&fixture, &rules, &schedule, 1).unwrap();
        let header = &fixture.header;
        for (index, valid) in [(1, true), (position, false)] {
            let claim = framed.check_rows(header, fixture.before, index).unwrap();
            let target = target(&fixture, &schedule, index);
            claim.check_commitment(&target, header).unwrap();
            let bound = claim.bind(&target, layout, fixture.draw, fixture.before, AFTER, header);
            assert_eq!(bound.is_ok(), valid, "position {position}, claim {index}");
            if !valid {
                assert!(matches!(bound, Err(Failure::Encoding(_))));
            }
        }
        assert_eq!(
            framed
                .check_package(header, |id| fixture.payloads.get(id).map(Vec::as_slice))
                .unwrap(),
            1
        );
    }
}

#[test]
fn registration_and_transaction_roots_are_authenticated() {
    let rules = rules();
    let schedule = launch();
    let mut fixture = body(&rules, &schedule, 2, &[], |_| {});
    let root = {
        let (prefix, _, _) = BodyPrefix::read(
            &fixture.raw,
            &fixture.header,
            &rules,
            &BTreeMap::new(),
            &bounds(&rules, 2),
            BlockVersion::Active,
        )
        .unwrap();
        prefix.improvement.unwrap().root
    };
    let at = fixture.raw.windows(32).position(|w| w == root).unwrap();
    fixture.raw[at] ^= 1;
    fixture.rebind();
    assert!(matches!(
        frame(&fixture, &rules, &schedule, 2),
        Err(Failure::Invalid("sibling registration root"))
    ));

    let height = fixture.header.height;
    let tx = signed_action(&rules, height, 400, 3, &[&[24][..], &[4; 32]].concat());
    let mut fixture = body(&rules, &schedule, 1, &[tx], |_| {});
    let framed = frame(&fixture, &rules, &schedule, 1).unwrap();
    check_sibling_transactions(&framed.prefix.txs, &fixture.header, net()).unwrap();
    let mut wrong = fixture.header.clone();
    wrong.tx_root[0] ^= 1;
    assert!(matches!(
        check_sibling_transactions(&framed.prefix.txs, &wrong, net()),
        Err(Failure::Invalid("sibling transaction roots"))
    ));
    drop(framed);
    for count in [0, 2] {
        fixture.header.tx_count = count;
        assert!(matches!(
            frame(&fixture, &rules, &schedule, 1),
            Err(Failure::Invalid("tx count"))
        ));
    }
}

#[test]
fn long_generated_row_streams_through_the_compact_route() {
    let rules = rules();
    let mut families = Registry::launch().families().to_vec();
    for family in &mut families {
        family.enabled = true;
    }
    let registry = Registry::new(families).unwrap();
    let mut levels = vec![0; 32];
    levels[3] = 7;
    let schedule = Plan::new(&registry, 2, levels)
        .unwrap()
        .schedule(&registry)
        .unwrap();
    let band = *schedule
        .bands()
        .iter()
        .find(|band| band.factor() == 126)
        .unwrap();
    assert_eq!(band.output_ids(), 16_128);
    let layout = RowLayout::new(BlockVersion::Active, Some(&schedule), &ORDINALS).unwrap();
    let long = vec![7; band.output_ids()];
    let fixture = body_with(&rules, &schedule, 1, &[], |at, row| {
        if at == (1, band.first()) {
            row.clear();
            layout
                .write_row(row, 1, band.first(), [(0, &[]); 2], [&long; 2])
                .unwrap();
        }
    });
    let framed = frame(&fixture, &rules, &schedule, 1).unwrap();
    let header = &fixture.header;
    let claim = framed
        .check_rows(header, fixture.before, band.first())
        .unwrap();
    let target = target(&fixture, &schedule, band.first());
    claim.check_commitment(&target, header).unwrap();
    let row = claim
        .bind(&target, layout, fixture.draw, fixture.before, AFTER, header)
        .unwrap();
    assert_eq!(row.raw.len(), 43 + 1024 * 126);
    assert!(row.raw.len() > 65_536);
    assert_eq!(row.histories[1].tokens().len(), 16_128);
    assert_eq!(
        framed
            .check_package(header, |id| fixture.payloads.get(id).map(Vec::as_slice))
            .unwrap(),
        1
    );
    // One more ID than the band allows fails the sibling's framing scan.
    let longer = vec![7; band.output_ids() + 1];
    let fixture = body_with(&rules, &schedule, 1, &[], |at, row| {
        if at == (1, band.first()) {
            row.truncate(39);
            for _ in 0..2 {
                VarU64(longer.len() as u64).encode(row);
                row.extend(longer.iter().flat_map(|id: &u32| id.to_le_bytes()));
            }
        }
    });
    let framed = frame(&fixture, &rules, &schedule, 1).unwrap();
    assert!(matches!(
        framed.check_rows(&fixture.header, fixture.before, 0),
        Err(Failure::Invalid("sibling item history count"))
    ));
}

#[test]
fn tip_sum_overflow_fails_before_any_detached_read() {
    use crate::node::policy1::sibling::Backing;

    let rules = rules();
    let schedule = launch();
    let height = body(&rules, &schedule, 1, &[], |_| {}).header.height;
    let settle = [&[24][..], &[4; 32]].concat();
    let parent = funded_grant(&rules, height);
    for (tips, overflow) in [([u128::MAX - 1, 1], false), ([u128::MAX, 1], true)] {
        let txs = [
            signed_action(&rules, height, 400, tips[0], &settle),
            signed_action(&rules, height, 401, tips[1], &settle),
        ];
        let mut fixture = body(&rules, &schedule, 1, &txs, |_| {});
        fixture.header.parameters = rules.terms.hash();
        fixture.header.bond = 1;
        let target = target(&fixture, &schedule, 0);
        let framed = frame(&fixture, &rules, &schedule, 1).unwrap();
        let envelope = HeaderEnvelope::new(BlockVersion::Active, fixture.header.clone());
        let bytes = envelope.encode_to_vec();
        let mut reads = 0;
        let checked = framed.authenticate(
            &target,
            envelope,
            &bytes,
            Backing {
                net: net(),
                ledger: &parent,
                terms: rules.terms,
                model: fixture.before,
            },
            |id| {
                reads += 1;
                fixture.payloads.get(id).map(Vec::as_slice)
            },
        );
        let Err(Failure::Invalid(reason)) = checked else {
            panic!("an unsigned header is never backed");
        };
        if overflow {
            assert_eq!(reason, "sibling tips overflow");
        } else {
            assert_ne!(reason, "sibling tips overflow");
        }
        assert_eq!(reads, 0);
    }
}
