//! Replay the checked tiny histories through the work and trial codecs.
use std::path::Path;

use nacre_codec::{Decode, Encode, Error, Hash, HashContext, Reader, VarU64, h};
use nacre_order::{
    BlockHeader, BlockHistory, CheckedBody, Conflict, DelayProof, OrderParameters, TrialHeights,
    TrialProof,
};
use nacre_replay::{Archive, Block, Stage, Traces, parse_hash};
use nacre_rules::ParameterTable;

fn improvement(bytes: &[u8], view: Hash) -> Result<TrialProof, Error> {
    let mut r = Reader::new(bytes);
    if u16::decode(&mut r)? != 6
        || VarU64::decode(&mut r)?.0 != 0
        || VarU64::decode(&mut r)?.0 != 0
        || Option::<Hash>::decode(&mut r)?.is_some()
        || !bool::decode(&mut r)?
    {
        return Err(Error::InvalidValue("tiny carrying body"));
    }
    let trial = TrialProof {
        anchor: Hash::decode(&mut r)?,
        start: u64::decode(&mut r)?,
        trial: u64::decode(&mut r)?,
        draw_height: u64::decode(&mut r)?,
        draw_block: Hash::decode(&mut r)?,
        seed: Hash::decode(&mut r)?,
        delay: {
            if Hash::decode(&mut r)? != view {
                return Err(Error::InvalidValue("seed or view"));
            }
            Hash::decode(&mut r)?; // Draw and remaining body checked by the fixture reader.
            DelayProof::decode(&mut r)?
        },
    };
    Ok(trial)
}

fn check_negatives(
    traces: &Traces,
    stage: Stage,
    row: &Block,
    branch: &mut BlockHistory,
    view: Hash,
) {
    let cases = row.summary["negative"].as_array().unwrap();
    let tip = branch.tip_id();
    let work = branch.chainwork();
    for case in cases {
        let target = case["block"]
            .as_str()
            .map(|s| parse_hash(s).unwrap())
            .unwrap_or(row.id);
        let wire = traces.get(stage, "BlockHeader", &target).unwrap().wire();
        let header = BlockHeader::decode_with(wire, &branch.active().parameters).unwrap();
        header
            .verify_work(&branch.next_work_key().unwrap())
            .unwrap();
        let body = traces
            .get(stage, "BlockBody", &header.body_id)
            .unwrap()
            .wire();
        header.verify_body_id(body).unwrap();
        let staged = branch.stage(header);
        let reason = case["reason"].as_str().unwrap();
        if case["case"] == "item dispute" {
            // Both the honest block and the corrupt sibling are mined and
            // stageable. A pending dispute alone cannot advance the tip.
            assert_eq!(staged.unwrap().id(), target);
            assert_eq!((branch.tip_id(), branch.chainwork()), (tip, work));
            continue;
        }
        if case["case"] == "above median drift" {
            assert_eq!(reason, "block time");
            assert_eq!(
                staged.unwrap_err(),
                Error::InvalidValue("block median time")
            );
        } else {
            let staged = staged.unwrap();
            let rejected = branch.settle(&staged, body, |header, bytes| {
                let trial = improvement(bytes, view)?;
                if case["case"] == "missing bytes" {
                    assert_eq!(case["withhold"], row.summary["inputs"]["payloads"][0]);
                    assert_eq!(case["verdict"], "pending");
                    return Err(Error::InvalidValue("missing-data"));
                }
                if case["case"] == "changed input" {
                    let id = parse_hash(case["payload"].as_str().unwrap()).unwrap();
                    let mut payload = traces
                        .get(stage, "EditPayload", &id)
                        .unwrap()
                        .wire()
                        .to_vec();
                    payload.push(u8::from_str_radix(case["append"].as_str().unwrap(), 16).unwrap());
                    if h(HashContext::EditPayload, &payload) != id {
                        return Err(Error::InvalidValue("payload hash"));
                    }
                }
                Ok(CheckedBody::Improvement {
                    trial,
                    gains: vec![header.gain],
                })
            });
            let Error::InvalidValue(actual) = rejected.unwrap_err() else {
                panic!("unexpected failure")
            };
            assert_eq!(
                actual,
                if reason == "delay end" {
                    "delay segment end"
                } else {
                    reason
                }
            );
        }
        assert_eq!(case["weight"], 0);
        assert_eq!((branch.tip_id(), branch.chainwork()), (tip, work));
    }
}

fn replay(traces: &Traces, stage: Stage, branch: &mut BlockHistory) {
    let table = OrderParameters::private_tiny();
    for row in traces.file(stage).blocks() {
        let claim = &row.summary["trial"];
        let t = TrialHeights::new(
            &table,
            *branch.success_heights().last().unwrap(),
            row.height,
        )
        .unwrap();
        for (field, actual) in [
            ("a", t.a),
            ("b", t.b),
            ("c", t.c),
            ("s", t.s),
            ("f", t.f),
            ("j", t.j),
        ] {
            assert_eq!(claim[field], actual);
        }
        let wire = traces.get(stage, "BlockHeader", &row.id).unwrap().wire();
        let header = BlockHeader::decode_with(wire, &table).unwrap();
        assert_eq!(header.encode_to_vec(), wire);
        let body = traces.get(stage, "BlockBody", &row.body).unwrap().wire();
        let checked = if row.improved() {
            let view = h(
                HashContext::ExamView,
                &[&[1, 0][..], &header.pool, &[0]].concat(),
            );
            check_negatives(traces, stage, row, branch, view);
            let trial = improvement(body, view).unwrap();
            let input = branch.draw_input().unwrap();
            assert_eq!(
                input.encode_to_vec(),
                traces
                    .get(stage, "DrawInput", &input.hash())
                    .unwrap()
                    .wire()
            );
            let (proof, seed) = DelayProof::generate(&input, &table).unwrap();
            assert_eq!(proof, trial.delay);
            assert_eq!(seed, branch.verify_trial(&trial).unwrap());
            assert_eq!(
                seed.encode_to_vec(),
                traces.get(stage, "SeedInput", &trial.seed).unwrap().wire()
            );
            assert_eq!(branch.demand().unwrap(), header.last_target);
            let registrations = branch.registration_blocks().unwrap();
            let landing = branch.trial().unwrap().heights;
            assert_eq!(registrations.len(), 2);
            assert_eq!(registrations[0].header().height, landing.a);
            assert_eq!(registrations[1].header().height, landing.c);
            let gain = row.summary["scoring"]["comparison"]["D"].as_u64().unwrap();
            CheckedBody::Improvement {
                trial,
                gains: vec![gain],
            }
        } else {
            CheckedBody::Ordinary
        };
        let staged = branch.stage(header).unwrap();
        assert_eq!(staged.id(), row.id);
        assert_eq!(
            branch.settle(&staged, body, |_, _| Ok(checked)).unwrap(),
            row.id
        );
        assert_eq!(branch.height(), row.height);
        assert_eq!(branch.chainwork(), row.chainwork);
    }
    assert_eq!(branch.tip_id(), traces.file(stage).tip());
}

fn extend_rowless(branch: &mut BlockHistory, height: u64) {
    let _work = crate::work::test_work();
    let body = [6, 0, 0, 0, 0, 0, 0];
    while branch.height() < height {
        let mut header = branch.block(branch.height()).unwrap().header().clone();
        header.parent = branch.tip_id();
        header.height += 1;
        header.time_ms += 600_000;
        header.work = branch.next_work().unwrap();
        header.gain = 0;
        header.item_count = 0;
        header.item_root = nacre_codec::merkle_root(&[] as &[Hash]);
        header.body_id = h(HashContext::BlockBody, &body);
        header.package_bytes = body.len() as u64;
        header.part_root = nacre_codec::merkle_root(&[body]);
        let key = branch.next_work_key().unwrap();
        let header = crate::work::mine_for_test(header, &key);
        let staged = branch.stage(header).unwrap();
        branch
            .settle(&staged, &body, |_, _| Ok(CheckedBody::Ordinary))
            .unwrap();
    }
}

/// The trace's own WorkWindow row, present only on a definition before the
/// per-block rule.
fn archived_window(traces: &Traces) -> Option<u64> {
    let genesis = traces.genesis().unwrap();
    let record = traces
        .get(Stage::Genesis, "ParameterTable", &genesis.parameters)
        .unwrap();
    let rows = nacre_codec::Versioned::<
        nacre_codec::SortedSet<nacre_rules::ParameterRow, { nacre_rules::MAX_ROWS }>,
        1,
    >::decode_exact(record.wire())
    .unwrap();
    rows.0
        .as_slice()
        .iter()
        .find(|row| (row.file, row.name.as_str()) == (6, "WorkWindow"))
        .map(|row| row.value as u64)
}

/// The archived periodic rule: from 2·WorkWindow every WorkWindow blocks,
/// scale by the clamped span between the medians a window apart.
fn archived_work(table: &OrderParameters, window: u64, times: &[u64], work: u64) -> u64 {
    let p = times.len() as u64 - 1;
    if p < 2 * window || !p.is_multiple_of(window) {
        return work;
    }
    let goal = u128::from(window * table.get("BlockMillis"));
    let span = nacre_order::median_time(table, times, p).unwrap()
        - nacre_order::median_time(table, times, p - window).unwrap();
    let scaled = u128::from(work) * goal / u128::from(span).clamp(goal / 2, goal * 2);
    scaled.clamp(
        u128::from(table.get("WorkMin")),
        u128::from(table.get("WorkMax")),
    ) as u64
}

/// New fork rows follow the current per-block rule. An archived summary
/// keeps the periodic rule of its own definition.
fn check_retarget(traces: &Traces, table: &OrderParameters) {
    let fork = traces.file(Stage::Retry).summary("fork").unwrap();
    let genesis_ms = traces.genesis().unwrap().time_ms;
    let window = archived_window(traces);
    for case in fork["retarget"].as_array().unwrap() {
        let step = case["step_ms"].as_u64().unwrap();
        let height = case["height"].as_u64().unwrap();
        let mut times = vec![genesis_ms];
        let mut work = table.get("InitialWork");
        let mut chainwork = 0u128;
        for h in 1..=height {
            work = match window {
                Some(window) => archived_work(table, window, &times, work),
                None => nacre_order::next_work(table, &times, work).unwrap(),
            };
            chainwork += u128::from(work);
            times.push(genesis_ms + h * step);
        }
        assert_eq!(case["work"], work);
        assert_eq!(
            case["chainwork"].as_number().unwrap().as_u128(),
            Some(chainwork)
        );
    }
}

#[test]
fn archived_rule_reproduces_the_published_fork_rows() {
    let table = OrderParameters::private_tiny();
    for (height, step, expected) in [(241, 300_000, (16, 1936)), (242, 1_200_000, (4, 1928))] {
        let mut times = vec![0];
        let (mut work, mut chainwork) = (table.get("InitialWork"), 0u128);
        for h in 1..=height {
            work = archived_work(&table, 120, &times, work);
            chainwork += u128::from(work);
            times.push(h * step);
        }
        assert_eq!((work, chainwork), expected);
        // The per-block rule moves work from the second block.
        let times: Vec<_> = (0..=2).map(|h| h * step).collect();
        assert_ne!(nacre_order::next_work(&table, &times[..2], 8).unwrap(), 8);
    }
}

#[test]
fn work_trials_and_fork_choice() {
    let traces = Traces::load(Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")).unwrap();
    let table = OrderParameters::private_tiny();
    check_retarget(&traces, &table);
    if traces.archive() == Archive::First {
        // The archive reader checks the legacy clock, work and fork summary.
        return;
    }
    let genesis = traces.genesis().unwrap();
    assert_eq!(
        OrderParameters::default().hash(),
        ParameterTable::default().hash()
    );
    assert_eq!(table.hash(), ParameterTable::private_tiny().hash());
    let mut main = BlockHistory::new(&genesis, &table).unwrap();
    let mut retry = main.clone();
    replay(&traces, Stage::MainOne, &mut main);
    assert_eq!(main.chainwork(), 144);
    replay(&traces, Stage::MainTwo, &mut main);
    replay(&traces, Stage::Retry, &mut retry);
    assert_eq!(main.success_heights(), [0, 18, 36]);
    assert_eq!(retry.success_heights(), [0, 36]);
    assert_eq!((main.chainwork(), retry.chainwork()), (288, 288));
    assert_eq!((main.last_target(), retry.last_target()), (17180, 8590));
    assert_eq!(main.common_ancestor(&retry).unwrap(), 17);

    let fork = traces.file(Stage::Retry).summary("fork").unwrap();
    let winner = parse_hash(fork["tie_winner"].as_str().unwrap()).unwrap();
    let mut selected = BlockHistory::new(&genesis, &table).unwrap();
    selected.select([&retry, &main]).unwrap();
    assert_eq!(selected.tip_id(), winner);
    let mut other = if winner == main.tip_id() {
        retry.clone()
    } else {
        main.clone()
    };
    let split = traces.height(Stage::MainOne);
    let common = split - 1;
    let finality = table.get("Finality");
    // The archive ends before the fork is deep enough to pin. Use rowless
    // component-test blocks to exercise the exact two pin boundaries.
    extend_rowless(&mut selected, split + finality + 1);
    extend_rowless(&mut other, split + finality - 1);
    let mut before_pin = other.clone();
    assert_eq!(before_pin.advance_checkpoint().unwrap(), common);
    let change = before_pin.select([&selected]).unwrap().unwrap();
    assert_eq!(change.common_height, common);
    assert_eq!(change.detach.len() as u64, finality);
    assert_eq!(change.attach.len() as u64, finality + 2);
    assert_eq!(before_pin.tip_id(), selected.tip_id());
    assert_eq!(fork["before_pin"], "rollback");
    extend_rowless(&mut other, split + finality);
    assert_eq!(other.advance_checkpoint().unwrap(), split);
    assert!(other.select([&selected]).is_err());
    assert_eq!(
        other.conflict(),
        Some(Conflict::SuperiorHistory {
            checkpoint: parse_hash(fork["conflicting_pin"].as_str().unwrap()).unwrap(),
            candidate: selected.tip_id(),
            common_height: common,
        })
    );
    assert_eq!(fork["after_pin"], "finality-conflict");

    let stale = &fork["stale"];
    let header = main.block(split + 1).unwrap().header().clone();
    assert_eq!(
        header.id(),
        parse_hash(stale["block"].as_str().unwrap()).unwrap()
    );
    retry.truncate(split).unwrap();
    assert_eq!(
        retry.tip_id(),
        parse_hash(stale["selected_parent"].as_str().unwrap()).unwrap()
    );
    assert_eq!(
        retry.stage(header).unwrap_err(),
        Error::InvalidValue("block link")
    );
}
