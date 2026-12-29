//! Execute all heights from coinless genesis. Compare the Python postings
//! only after the journal has derived its own payouts and closing State.
#[path = "traces/ordinary.rs"]
mod ordinary;

use std::collections::BTreeMap;
use std::path::Path;

use nacre_codec::{Decode, Encode, Hash, HashContext, Reader, h};
use nacre_crypto::Net;
use nacre_ledger::*;
use nacre_replay::{Archive, Block, Record, Stage, Traces, parse_hash};
use nacre_state::{AuthenticatedHeader, LedgerProof};

fn reference(record: &Record, field: &str) -> Hash {
    parse_hash(record.inputs()[field].as_str().unwrap()).unwrap()
}

fn authority<'a>(
    traces: &'a Traces,
    stage: Stage,
    record: &Record,
    policy: AuthorityPolicy,
) -> (&'a [u8], AuthorityContent) {
    let kind = if record.kind() == "Commitment" {
        "CommitmentCore"
    } else {
        "RevealCore"
    };
    let core = traces
        .get(stage, kind, &reference(record, "core"))
        .unwrap()
        .wire();
    let proof = traces
        .get(stage, "Authority", &reference(record, "authorization"))
        .unwrap()
        .wire();
    let mut r = Reader::new(record.wire());
    assert_eq!(r.take(core.len()).unwrap(), core);
    assert_eq!(r.take(proof.len()).unwrap(), proof);
    if record.kind() == "Commitment" {
        assert!(!bool::decode(&mut r).unwrap());
    }
    assert_eq!(r.remaining(), 0);
    (
        core,
        AuthorityContent::from_nbe(proof, policy.caps).unwrap(),
    )
}

fn score(traces: &Traces, stage: Stage, id: Hash) -> (ScoreTemplate, u128) {
    let wire = traces.get(stage, "BlockHeader", &id).unwrap().wire();
    let mut r = Reader::new(wire);
    let template = ScoreTemplate::decode(&mut r).unwrap();
    // These trace landings are keyless and carry no mining proof.
    assert!(!bool::decode(&mut r).unwrap());
    assert_eq!(template.bond, 0);
    let nonce = u128::decode_exact(r.remaining_bytes()).unwrap();
    (template, nonce)
}

fn check_proof(
    traces: &Traces,
    stage: Stage,
    id: Hash,
    header: &AuthenticatedHeader,
    ledger: &Ledger,
    key: LedgerKey,
) {
    let balance = traces.get(stage, "BalanceProof", &id).unwrap();
    let path = traces
        .get(stage, "LedgerProof", &reference(balance, "leaf"))
        .unwrap();
    let expected = ledger.get(&key).unwrap();
    let built = ledger.prove(&key).unwrap();
    assert_eq!(built.encode_to_vec(), path.wire());
    assert_eq!(LedgerProof::decode_exact(path.wire()).unwrap(), built);
    if matches!(key, LedgerKey::AcceptedCommit(_)) {
        // The generic proof wrapper still requires a v1 value envelope.
        // Check the path and the accepted commit's v2 value separately.
        assert!(nacre_state::verify_proof(
            &ledger.root(),
            &key.state_key(),
            built.value(),
            built.proof().as_proof(),
        ));
        assert_eq!(
            LedgerLeaf::decode_exact_for(&key, built.value().unwrap()).unwrap(),
            expected.unwrap(),
        );
        return;
    }
    assert_eq!(
        verify_balance_proof(balance.wire(), header, &key).unwrap(),
        expected
    );
    assert_eq!(
        nacre_state::verify_balance_proof(
            balance.wire(),
            header,
            &key.state_key(),
            |r| SettlementState::decode(r).map(|_| ()),
            |digest, r| LedgerLeaf::decode_proven(&key, digest, r)
        )
        .unwrap(),
        expected
    );
}

fn check_postings(
    traces: &Traces,
    stage: Stage,
    row: &Block,
    template: &ScoreTemplate,
    closed: &ClosedHeight,
) -> usize {
    let ledger = closed.settled.ledger();
    let state = closed.settled.state();
    assert_eq!(state.hash(), row.state);
    assert_eq!(
        state.encode_to_vec(),
        traces.get(stage, "State", &row.state).unwrap().wire()
    );
    let summary = &row.summary["settlement"];
    assert_eq!(
        ledger.root(),
        parse_hash(summary["ledger"].as_str().unwrap()).unwrap()
    );
    assert_eq!(ledger.outstanding().unwrap(), state.supply);
    let header = AuthenticatedHeader::from_checked_block(row.id, row.state);
    let proofs = row.summary["proofs"]["balances"].as_array().unwrap();
    let mut paths = proofs
        .iter()
        .map(|p| parse_hash(p.as_str().unwrap()).unwrap());
    for change in summary["changes"].as_array().unwrap() {
        let digest = parse_hash(change["key"].as_str().unwrap()).unwrap();
        let key = LedgerKey::decode_exact(traces.get(stage, "StateKey", &digest).unwrap().wire())
            .unwrap();
        assert_eq!(key.state_key(), digest);
        let value = parse_hash(change["value"].as_str().unwrap()).unwrap();
        let leaf = ledger.get(&key).unwrap().unwrap();
        let bytes = traces.get(stage, "StateValue", &value).unwrap().wire();
        assert_eq!(leaf.declared_len(), bytes.len());
        assert_eq!(leaf.encode_for(&key).unwrap(), bytes);
        if let LedgerKey::ImmatureCredit { unlock, account } = key {
            assert_eq!(unlock, row.height + 100);
            let LedgerLeaf::ImmatureCredit(credit) = leaf else {
                panic!("expected credit")
            };
            let mut expected = if account == template.producer {
                closed.awards.producer
            } else {
                0
            };
            if row.improved()
                && account
                    == parse_hash(
                        row.summary["improvement"]["ordered"][0]["author"]
                            .as_str()
                            .unwrap(),
                    )
                    .unwrap()
            {
                expected += closed.payouts[0];
            }
            assert_eq!(credit.amount, expected);
            assert_eq!(ledger.spendable(account).unwrap(), 0);
            let due = key.due_key(unlock).unwrap();
            assert_eq!(
                ledger.get(&due).unwrap(),
                Some(LedgerLeaf::Due(DueEvent::Mature {
                    amount: expected,
                    recipient: account
                }))
            );
        }
        check_proof(traces, stage, paths.next().unwrap(), &header, ledger, key);
    }
    let absent = LedgerKey::Account(template.producer);
    assert_eq!(ledger.get(&absent).unwrap(), None);
    check_proof(
        traces,
        stage,
        paths.next().unwrap(),
        &header,
        ledger,
        absent,
    );
    assert_eq!(paths.next(), None);
    proofs.len()
}

fn replay(
    traces: &Traces,
    stage: Stage,
    terms: &SettlementParameters,
    mut parent: SettledLedger,
) -> (SettledLedger, usize) {
    let policy = terms.authority_policy();
    let mut proofs = 0;
    let mut registrations = BTreeMap::new();
    let mut snapshot = parent.ledger().clone();
    for row in traces.file(stage).blocks() {
        let (template, nonce) = score(traces, stage, row.id);
        let net = Net::new(template.network, template.fork).unwrap();
        let trial = &row.summary["trial"];
        let opening = TrainingAttempt {
            net,
            start: row.height,
            trial: trial["j"].as_u64().unwrap(),
            anchor: row.parent,
        };
        let attempt = if row.improved() {
            let start = row.height - 17;
            TrainingAttempt {
                net,
                start,
                trial: traces.block(stage, start).unwrap().summary["trial"]["j"]
                    .as_u64()
                    .unwrap(),
                anchor: traces.release_at(stage, start - 1).unwrap().block_id,
            }
        } else {
            opening
        };
        let kind = if row.improved() {
            BlockKind::Improvement {
                attempt,
                start_root: snapshot.root(),
            }
        } else {
            BlockKind::Ordinary(attempt)
        };
        let mut journal = parent
            .begin_staggered_height(
                terms,
                BlockContext {
                    net,
                    genesis: template.genesis,
                    parent: row.parent,
                    pool: template.pool,
                    kind,
                },
                Some(opening),
            )
            .unwrap();
        assert_eq!(journal.height(), row.height);
        // The row at start + 1 repeats the same bytes and start snapshot.
        if row.summary["inputs"]["registrations"]
            .as_array()
            .unwrap()
            .len()
            == 2
        {
            snapshot = journal.effective_parent().clone();
            registrations.clear();
        }
        for id in row.summary["inputs"]["registrations"].as_array().unwrap() {
            let commit = parse_hash(id.as_str().unwrap()).unwrap();
            let record = traces.get(stage, "Commitment", &commit).unwrap();
            let (core, auth) = authority(traces, stage, record, policy);
            let context = nacre_rules::trials::decode_context(&mut Reader::new(core)).unwrap();
            let registered = TrainingAttempt {
                net,
                start: context.start,
                trial: context.trial,
                anchor: context.anchor,
            };
            let signed =
                verify_commitment(&snapshot, registered, core, &auth, None, policy).unwrap();
            assert_eq!(signed.id(), commit);
            assert_eq!(signed.fee(), 0);
            let stamp = h(HashContext::CommitStamp, core);
            assert_eq!(stamp[0], 0);
            assert!(stamp[1] < 128);
            let core_id = h(HashContext::CommitCore, core);
            let first = registrations.entry(core_id).or_insert((row.height, signed));
            assert_eq!(first.0, registered.start);
            assert_eq!(first.1.id(), commit);
        }
        let mut awards = Vec::new();
        if row.improved() {
            assert!(LedgerProof::decode_exact(&row.malformed("ledger_proof").unwrap()).is_err());
            let imp = &row.summary["improvement"];
            let seed = parse_hash(imp["seed"].as_str().unwrap()).unwrap();
            // The two declarations overlap. Rank the distinct cores after
            // suppressing the repeated registration in the second block.
            let mut ranked = Vec::new();
            for (&core, (height, signed)) in &registrations {
                let mut wire = 6u16.encode_to_vec();
                template.network.encode(&mut wire);
                template.fork.encode(&mut wire);
                attempt.anchor.encode(&mut wire);
                attempt.trial.encode(&mut wire);
                seed.encode(&mut wire);
                core.encode(&mut wire);
                let rank = h(HashContext::RegistrationOrder, &wire);
                assert_eq!(
                    traces
                        .get(stage, "RegistrationOrder", &rank)
                        .unwrap()
                        .wire(),
                    wire
                );
                ranked.push(((*height, rank, core), signed));
            }
            ranked.sort_by_key(|x| x.0);
            assert_eq!(ranked.len(), 2);
            for (i, (_, registration)) in ranked.iter().enumerate() {
                assert_eq!(
                    registration.id(),
                    parse_hash(imp["ordered"][i]["id"].as_str().unwrap()).unwrap()
                );
            }
            let winner = ranked[0].1;
            assert_eq!(
                winner.id(),
                parse_hash(imp["admitted"][0].as_str().unwrap()).unwrap()
            );
            let accepted = traces
                .get(
                    stage,
                    "Accepted",
                    &parse_hash(imp["accepted"].as_str().unwrap()).unwrap(),
                )
                .unwrap();
            let reveal = traces
                .get(stage, "Reveal", &reference(accepted, "opening"))
                .unwrap();
            let (core, auth) = authority(traces, stage, reveal, policy);
            journal
                .verify_enrolled_opening(winner, core, &auth)
                .unwrap();
            awards.push(AcceptedAward {
                commit: winner.id(),
                author: winner.author(),
                gain: template.gain,
                bounty: winner.bounty(),
            });
            for example in row.summary["negative"].as_array().unwrap() {
                if let Some(id) = example["block"].as_str() {
                    let (sibling, _) = score(traces, stage, parse_hash(id).unwrap());
                    assert_eq!((sibling.height, sibling.parent), (row.height, row.parent));
                }
            }
        }
        let closed = journal
            .close(
                HeightClose {
                    accepted: &awards,
                    gain: template.gain,
                    model: row.model,
                    minimum: parent.state().minimum,
                    upgrade: parent.state().upgrade,
                    producer: template.producer,
                },
                &template,
                None,
                nonce,
            )
            .unwrap();
        let expected = &row.summary["settlement"];
        assert_eq!(
            closed.subsidy,
            expected["gross"].as_number().unwrap().as_u128().unwrap()
        );
        assert_eq!(
            closed.awards.mint,
            expected["mint"].as_number().unwrap().as_u128().unwrap()
        );
        assert_eq!(
            closed.awards.producer,
            expected["producer_pay"]
                .as_number()
                .unwrap()
                .as_u128()
                .unwrap()
        );
        let pay: Vec<_> = expected["payout"]["pay"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|v| u128::from(v.as_u64().unwrap()))
            .collect();
        assert_eq!(closed.payouts, pay);
        assert_eq!(
            (closed.bond, closed.burned, closed.billed_work, closed.tips),
            (0, 0, 0, 0)
        );
        proofs += check_postings(traces, stage, row, &template, &closed);
        parent = closed.settled;
    }
    (parent, proofs)
}

#[test]
fn replay_postings_and_balance_paths() {
    let traces = Traces::load(Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")).unwrap();
    let genesis = traces.genesis().unwrap();
    let file = traces.file(Stage::Genesis);
    let state =
        SettlementState::decode_exact(file.get("State", &genesis.initial_state).unwrap().wire())
            .unwrap();
    let zero = SettledLedger::from_state(0, 0, state, Ledger::new()).unwrap();
    let genesis_proof =
        parse_hash(file.summary("balance_proofs").unwrap()[0].as_str().unwrap()).unwrap();
    let account = parse_hash(
        file.summary("test_only_keys").unwrap()[0]["account"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    check_proof(
        &traces,
        Stage::Genesis,
        genesis_proof,
        &AuthenticatedHeader::from_checked_genesis(file.tip(), genesis.initial_state),
        zero.ledger(),
        LedgerKey::Account(account),
    );
    if traces.archive() == Archive::First {
        // The archive reader verifies the historical postings and sparse paths
        // using the historical fact widths and rule table.
        return;
    }
    let terms = SettlementParameters::from_checked_table(
        file.get("ParameterTable", &genesis.parameters)
            .unwrap()
            .wire(),
    )
    .unwrap();
    let (one, n1) = replay(&traces, Stage::MainOne, &terms, zero.clone());
    assert_eq!(one.state().supply, 450_385_802);
    let (two, n2) = replay(&traces, Stage::MainTwo, &terms, one);
    let (retry, n3) = replay(&traces, Stage::Retry, &terms, zero.clone());
    assert_eq!([1, n1, n2, n3], [1, 75, 75, 147]);
    assert_eq!(
        (two.state().supply, retry.state().supply),
        (901_157_406, 900_385_802)
    );
    assert_ne!(two.ledger().root(), retry.ledger().root());
    ordinary::extend(&traces, terms, two);
    ordinary::funded(&traces, terms, &zero);
}
