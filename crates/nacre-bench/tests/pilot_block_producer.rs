mod support;

// Order scoring admits buffers through live heap accounting, which refuses
// with a typed measurement error without the counting global allocator.
#[global_allocator]
static ALLOCATOR: nacre_host::alloc::CountingAllocator = nacre_host::alloc::CountingAllocator;

use std::{
    cell::Cell,
    collections::BTreeMap,
    fs,
    num::NonZeroUsize,
    path::Path,
    process::Command,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
        mpsc,
    },
    time::{Duration, Instant},
};

use nacre_bench::{
    Result,
    block::producer::{
        self, Child, Control, Error, Interruption, Ordinary, Scored, ScoredTransactions,
        Unavailable,
    },
};
use nacre_codec::{Decode, Encode, Hash, Reader};
use nacre_crypto::{HybridSecretKey, Net, SigningPurpose};
use nacre_exam::{CatalogSource, ObjectKey, ObjectKind};
use nacre_ledger::{AuthRule, Outcome as TransactionOutcome, Proof, SignedTx, SigningContext};
use nacre_model::{Config, Profile};
use nacre_order::{
    BlockHeader, CheckedWorkRequest, CheckedWorkTemplate, DelayProof, OrderParameters,
    TrialHeights, TrialProof,
    node::{
        BlockInput, Check, CheckedScoreRules, Coordinator, Failure, Omission, ScoreExecution,
        ScoreFamilies, ScoreSide, ScoredBudget, ScoredPreview, Select, TransactionBudget,
    },
};
use nacre_rules::{
    DEFINITION_PATHS, Genesis, GenesisBundle, GenesisDocuments, ParameterTable, PoolCommitments,
    capacity::{CapacityParameters, Exponents, work_charge},
    grants::{GrantError, GrantParameters, ScoreMode, ScoreShape, score_mode},
    trials::RevealCore,
};
use nacre_scorer::{
    GroupProjector, ProjectionOutput, ProjectionWeights, Projector, QuantizedWeights,
    allowance::{
        Amounts, Cancellation, Cause, DeviceCall, Meter, Outcome, Phase, Placement, ResourceKind,
    },
    weights::SnapshotBinding,
};
use nacre_store::{BudgetLimits, Charge, Manifest};
use nacre_text::Tokenizer;
use serde_json::Value;

const CUTOFF: Duration = Duration::from_secs(480);
const TICK: Duration = Duration::from_nanos(1);
const COLD_CASE: &str = "NACRE_TEST_PRODUCER_COLD_CASE";

fn unhex(raw: &str) -> Vec<u8> {
    assert_eq!(raw.len() % 2, 0);
    (0..raw.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&raw[index..index + 2], 16).unwrap())
        .collect()
}

fn id(value: &Value) -> Hash {
    unhex(value.as_str().unwrap()).try_into().unwrap()
}

fn wire(trace: &Value, kind: &str, hash: Option<Hash>) -> Vec<u8> {
    let mut objects = trace["objects"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|object| object["type"] == kind && hash.is_none_or(|key| id(&object["id"]) == key));
    let object = objects
        .next()
        .unwrap_or_else(|| panic!("missing {kind} {hash:?}"));
    assert!(objects.next().is_none(), "ambiguous {kind} {hash:?}");
    unhex(object["nbe"].as_str().unwrap())
}

fn catalog(trace: &Value) -> impl CatalogSource {
    let kinds = [
        ObjectKind::Pool,
        ObjectKind::Suites,
        ObjectKind::Shard,
        ObjectKind::Document,
        ObjectKind::Problem,
        ObjectKind::Source,
        ObjectKind::Blob,
    ];
    let objects: BTreeMap<_, _> = trace["objects"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|object| {
            let kind = kinds.iter().find(|kind| object["type"] == kind.name())?;
            Some((
                ObjectKey::new(*kind, id(&object["id"])),
                unhex(object["nbe"].as_str().unwrap()),
            ))
        })
        .collect();
    move |key, limit| match objects.get(&key) {
        Some(bytes) if bytes.len() <= limit => Ok(Some(bytes.clone())),
        Some(_) => Err(nacre_exam::Error::WrongCopy(key)),
        None => Ok(None),
    }
}

fn block(trace: &Value, height: usize) -> BlockInput {
    let summary = &trace["blocks"][height - 1];
    assert_eq!(summary["height"], height);
    BlockInput {
        header: wire(trace, "BlockHeader", Some(id(&summary["block"]))),
        body: wire(trace, "BlockBody", Some(id(&summary["body"]))),
        payloads: summary["inputs"]["payloads"]
            .as_array()
            .unwrap()
            .iter()
            .map(|key| (id(key), wire(trace, "EditPayload", Some(id(key)))))
            .collect(),
    }
}

fn scored_inputs(
    trace: &Value,
    height: usize,
    order: &OrderParameters,
) -> Result<(Vec<u8>, TrialProof)> {
    let signed = wire(trace, "Reveal", None);
    let reveal = RevealCore::decode(&mut Reader::new(&signed))?;
    let summary = &trace["blocks"][height - 1]["improvement"];
    let heights = TrialHeights::new(order, 0, reveal.context.start)?;
    assert_eq!(heights.b, height as u64);
    let proof = TrialProof {
        anchor: reveal.context.anchor,
        start: heights.a,
        trial: heights.j,
        draw_height: heights.s,
        draw_block: id(&summary["draw_block"]),
        seed: id(&summary["seed"]),
        delay: DelayProof::decode_with(
            &wire(trace, "DelayProof", Some(id(&summary["delay"]))),
            order,
        )?,
    };
    Ok((signed, proof))
}

fn assert_template(actual: &BlockInput, expected: &BlockInput) -> Result<BlockHeader> {
    let header = BlockHeader::decode_exact(&actual.header)?;
    let mut expected_header = BlockHeader::decode_exact(&expected.header)?;
    expected_header.nonce = 0;
    assert_eq!(actual.header, expected_header.encode_to_vec());
    assert_eq!(actual.body, expected.body);
    assert_eq!(actual.payloads, expected.payloads);
    assert_eq!(header.bond, 0);
    assert!(header.score_auth.is_none());
    Ok(header)
}

fn assert_landing_budget<S: CatalogSource>(node: &Coordinator<S>, expected: &Value) -> Result<()> {
    let report = node.budget_status(None)?;
    let scoring = &expected["scoring"];
    let checked = &expected["verification"];
    let footprint = &scoring["footprint"];
    let amount = |value: &Value| u128::from(value.as_u64().unwrap());
    let endpoints: Vec<u128> = scoring["work"]
        .as_array()
        .unwrap()
        .iter()
        .map(|column| column.as_object().unwrap().values().map(amount).sum())
        .collect();
    assert_eq!(report.at.block_id, id(&expected["block"]));
    assert_eq!(report.mode, ScoreMode::FullCheck);
    assert_eq!(report.endpoint_work, endpoints);
    assert_eq!(report.selected.regular_work, endpoints.iter().sum::<u128>());
    assert_eq!(report.selected.position_work, amount(&scoring["change"]));
    assert_eq!(report.selected.positions, amount(&footprint["positions"]));
    assert_eq!(report.selected.raw_bytes, amount(&footprint["raw_bytes"]));
    assert_eq!(report.selected.auxiliary_work, 0);
    assert_eq!(report.selected.total_work(), amount(&scoring["total"]));
    let checks = report.checks.expect("recorded full check");
    assert_eq!(checks.checked_pairs, Some(1));
    assert_eq!(
        checks.checked_rows,
        Some(checked["checked"].as_u64().unwrap())
    );
    assert_eq!(checks.local_work, Some(amount(&checked["work"])));
    Ok(())
}

fn check_plan(table: &ParameterTable) -> Result<()> {
    let launch = Config::nacre();
    let panel = launch.worst_panel_work()?;
    assert_eq!(panel, 131_437_182_843_904);
    let dense = Manifest::layout_stats(&launch)?.chunk_references as u128;
    assert_eq!(dense, 8_666);
    for (positions, work) in [
        (dense - 1, 272_178_338_592_768),
        (dense, 272_179_412_334_592),
        (dense + 1, 272_180_486_076_416),
    ] {
        let reservation = work_charge(&[panel, panel], positions)?;
        assert_eq!(reservation, work);
        let footprint = Charge {
            destinations: positions,
            ..Default::default()
        };
        for limit in [positions - 1, positions, positions + 1] {
            assert_eq!(
                footprint.check(BudgetLimits::from_positions(limit)).is_ok(),
                limit >= positions,
            );
        }
    }
    let one = CapacityParameters::from_table(table).chunk_limits(Exponents::default());
    assert_eq!((one.positions, one.bytes), (32_768, 16 << 30));
    for (kind, limit) in [("positions", one.positions), ("bytes", one.bytes)] {
        for demand in [limit - 1, limit, limit + 1] {
            let charge = if kind == "positions" {
                Charge {
                    destinations: demand,
                    ..Default::default()
                }
            } else {
                Charge {
                    bytes: demand,
                    ..Default::default()
                }
            };
            assert_eq!(charge.check(one).is_ok(), demand <= limit, "{kind}");
        }
    }
    assert!(work_charge(&[u128::MAX, 1], 0).is_err());
    assert!(work_charge(&[panel, panel], u128::MAX).is_err());
    let limit = table
        .value(6, "UnbondedBudget")
        .expect("unbonded work limit");
    assert_eq!(limit, 300_000_000_000_000);
    let params = GrantParameters {
        unbonded_budget: limit,
        ..Default::default()
    };
    let shape = |comparisons, full_check_work| ScoreShape {
        comparisons,
        full_check_work,
        within_one_unit: true,
    };
    for work in [limit - 1, limit, limit + 1] {
        assert_eq!(
            score_mode(params, shape(1, work), 0, false, 0, 0),
            if work <= limit {
                Ok(ScoreMode::FullCheck)
            } else {
                Err(GrantError::ScoreMode)
            },
        );
    }
    assert_eq!(
        score_mode(params, shape(0, 0), 0, false, 0, 0),
        Ok(ScoreMode::Rowless)
    );
    assert_eq!(
        score_mode(params, shape(2, 272_179_412_334_592), 0, false, 0, 0),
        Err(GrantError::ScoreMode),
    );
    let price = 1u128 << 30;
    let last = (limit - 2 * panel) / price;
    for positions in [last - 1, last, last + 1] {
        let work = work_charge(&[panel, panel], positions)?;
        assert_eq!(
            score_mode(params, shape(1, work), 0, false, 0, 0).is_ok(),
            positions <= last,
        );
    }
    Ok(())
}

fn check_input_and_meter() -> Result<()> {
    assert_eq!(producer::input_bytes([], 0)?, 0);
    assert_eq!(producer::input_bytes([0, 1], 1)?, 1);
    assert!(matches!(
        producer::input_bytes([u128::MAX, 1], u128::MAX),
        Err(Error::InputSizeOverflow)
    ));
    for count in [3u128, 8] {
        let bytes = 2 * count;
        for available in [bytes - 1, bytes, bytes + 1] {
            let result = producer::input_bytes((0..count).map(|_| 2), available);
            if available < bytes {
                assert!(
                    matches!(result, Err(Error::InputBytes { required, available: seen }) if required == bytes && seen == available)
                );
            } else {
                assert_eq!(result?, bytes);
            }
        }
        let demand = Amounts::default()
            .with(ResourceKind::Work, 1)
            .with(ResourceKind::UploadCalls, 1)
            .with(ResourceKind::UploadBytes, 2);
        for kind in [ResourceKind::Work, ResourceKind::UploadBytes] {
            let required = count * demand.get(kind);
            for available in [required - 1, required, required + 1] {
                let limits = Amounts::default()
                    .with(ResourceKind::Work, count)
                    .with(ResourceKind::UploadCalls, count)
                    .with(ResourceKind::UploadBytes, bytes)
                    .with(kind, available);
                let meter = Meter::new(limits, Cancellation::default());
                for index in 0..count {
                    let placement = if index % 2 == 0 {
                        Placement::Simulated { worker: 0 }
                    } else {
                        Placement::Cpu
                    };
                    let phase = if placement == Placement::Cpu {
                        Phase::Replay
                    } else {
                        Phase::Forward
                    };
                    match meter.reserve(demand, phase, placement) {
                        Ok(mut hold) => {
                            hold.issue(DeviceCall::Work(1))?.finish(if index == 0 {
                                Outcome::Failed
                            } else {
                                Outcome::Completed
                            });
                            hold.issue(DeviceCall::Upload(2))?
                                .finish(Outcome::Completed);
                        }
                        Err(nacre_scorer::Error::Resource(error)) => {
                            assert_eq!(
                                (error.kind, error.cause, error.used),
                                (kind, Cause::Limit, (count - 1) * demand.get(kind))
                            );
                            assert_eq!(index, count - 1);
                            assert!(available < required);
                        }
                        Err(error) => return Err(error.into()),
                    }
                }
                let usage = meter.usage();
                assert_eq!(
                    usage.attempted.get(kind),
                    if available < required {
                        required - demand.get(kind)
                    } else {
                        required
                    }
                );
                assert_eq!(usage.failed.get(ResourceKind::Work), 1);
                assert_eq!(usage.held, Amounts::default());
            }
        }
    }
    // A very large failed call spends its allowance even when retried elsewhere.
    let meter = Meter::new(
        Amounts::default().with(ResourceKind::Work, u128::MAX),
        Cancellation::default(),
    );
    let mut hold = meter.reserve(
        Amounts::default().with(ResourceKind::Work, u128::MAX),
        Phase::Forward,
        Placement::Simulated { worker: 0 },
    )?;
    hold.issue(DeviceCall::Work(u128::MAX))?
        .finish(Outcome::Failed);
    drop(hold);
    assert!(matches!(
        meter.reserve(Amounts::default().with(ResourceKind::Work, 1), Phase::Replay, Placement::Cpu),
        Err(nacre_scorer::Error::Resource(error)) if error.cause == Cause::Limit && error.used == u128::MAX
    ));
    Ok(())
}

fn check_ordinary<S: CatalogSource>(
    node: &Coordinator<S>,
    child: Child,
    expected: &BlockInput,
    main: &Value,
) -> Result<()> {
    let ids = main["blocks"][0]["inputs"]["registrations"]
        .as_array()
        .unwrap();
    let raw: Vec<_> = ids
        .iter()
        .map(|key| wire(main, "Commitment", Some(id(key))))
        .collect();
    assert_eq!(raw.len(), 2);
    // The template reports successful IDs in ID order, independently of body order.
    let mut enrolled = [id(&ids[0]), id(&ids[1])];
    enrolled.sort_unstable();
    let tx: &[&[u8]] = &[&[0], &[1, 0], &[0]];
    let regs = [&raw[1][..], &raw[0], &raw[1]];
    let registration_budget = TransactionBudget {
        entries: regs.len(),
        bytes: regs.iter().map(|record| record.len()).sum(),
    };
    let transaction_budget = TransactionBudget {
        entries: tx.len(),
        bytes: tx.iter().map(|record| record.len()).sum(),
    };
    let bytes = (registration_budget.bytes + transaction_budget.bytes) as u128;
    let measure = |registration_budget, transaction_budget, available| {
        producer::ordinary(
            node,
            child,
            Ordinary {
                registrations: &regs,
                transactions: tx,
                registration_budget,
                transaction_budget,
            },
            &Control::new(Instant::now() + CUTOFF, available),
            Instant::now,
        )
    };
    for available in [bytes - 1, bytes, bytes + 1] {
        let run = measure(registration_budget, transaction_budget, available);
        assert!(run.elapsed.is_some());
        assert!(run.unavailable.contains(&Unavailable::FinalReplayResources));
        if available < bytes {
            assert!(
                matches!(run.result, Err(Error::InputBytes { required, .. }) if required == bytes)
            );
            assert_eq!(run.input_bytes, None);
        } else {
            assert_eq!(run.input_bytes, Some(bytes));
            let template = run.result?;
            assert_template(&template.input, expected)?;
            assert_eq!(template.parent, child.parent);
            assert_eq!(template.work_key, child.parent.head.block_id);
            assert_eq!(
                template.transactions.omitted,
                [(0, Omission::Framing), (1, Omission::Framing)]
            );
            assert!(template.transactions.included.is_empty());
            assert!(template.transactions.receipts.is_empty());
            assert_eq!(template.registered, enrolled);
        }
    }
    for (owner, resource, exact) in [
        ("registration", "entries", registration_budget.entries),
        ("registration", "bytes", registration_budget.bytes),
        ("transaction", "entries", transaction_budget.entries),
        ("transaction", "bytes", transaction_budget.bytes),
    ] {
        for limit in [exact - 1, exact, exact + 1] {
            let mut registration = registration_budget;
            let mut transaction = transaction_budget;
            let budget = if owner == "registration" {
                &mut registration
            } else {
                &mut transaction
            };
            if resource == "entries" {
                budget.entries = limit;
            } else {
                budget.bytes = limit;
            }
            let run = measure(registration, transaction, bytes);
            if limit < exact {
                let expected = format!("{owner} queue {resource}");
                assert!(
                    matches!(run.result, Err(Error::Producer(Failure::StagingCapacity(label))) if label == expected),
                    "{owner} {resource}"
                );
            } else {
                assert_template(&run.result?.input, expected)?;
            }
        }
    }
    let checked = CheckedWorkTemplate::prepare(
        node,
        child.parent,
        child.payout,
        child.time_ms,
        CheckedWorkRequest::Transactions {
            registrations: &regs,
            transactions: tx,
        },
    )?
    .expect("checked B32b ordinary template");
    assert_eq!(
        checked.header().encode_to_vec(),
        measure(registration_budget, transaction_budget, bytes)
            .result?
            .input
            .header
    );
    Ok(())
}

fn check_clock<S: CatalogSource>(
    node: &Coordinator<S>,
    child: Child,
    expected: &BlockInput,
) -> Result<()> {
    let start = Instant::now();
    let empty = TransactionBudget {
        entries: 0,
        bytes: 0,
    };
    let request = || Ordinary {
        registrations: &[],
        transactions: &[],
        registration_budget: empty,
        transaction_budget: empty,
    };
    let active = node
        .try_bind_mining_scope()
        .expect("initial mining admission");
    let cancelled = AtomicBool::new(false);
    let state = Mutex::new(());
    let (guard, retiring) = active.retire(&cancelled, &state);
    let retiring = retiring.expect("retirement registered");
    drop(guard);
    assert!(cancelled.load(Ordering::Acquire));
    let (ready, drain) = mpsc::channel();
    node.notify_mining_scope_available(ready);
    let blocked = producer::ordinary(
        node,
        child,
        request(),
        &Control::new(start + CUTOFF, 0),
        Instant::now,
    );
    assert!(matches!(blocked.result, Err(Error::MiningScopeRetiring)));
    assert!(blocked.elapsed.is_some());
    assert!(matches!(drain.try_recv(), Err(mpsc::TryRecvError::Empty)));
    drop(retiring);
    drain.try_recv()?;

    let rowless = producer::ordinary(
        node,
        child,
        request(),
        &Control::new(start + CUTOFF, 0),
        Instant::now,
    );
    assert!(rowless.elapsed.is_some());
    assert_eq!(rowless.interruption, None);
    assert_template(&rowless.result?.input, expected)?;
    println!("Rowless preparation elapsed {:?}", rowless.elapsed);
    let expired = producer::ordinary(
        node,
        child,
        request(),
        &Control::new(start + CUTOFF, 0),
        || start + CUTOFF,
    );
    assert!(matches!(
        expired.result,
        Err(Error::Interrupted(Interruption::Deadline))
    ));
    assert_eq!(expired.interruption, Some(Interruption::Deadline));
    assert_eq!(expired.input_bytes, None);
    assert!(!expired.discarded);
    for elapsed in [CUTOFF - TICK, CUTOFF, CUTOFF + TICK] {
        let reads = Cell::new(0);
        let clock = || {
            let index = reads.get();
            reads.set(index + 1);
            if index < 2 { start } else { start + elapsed }
        };
        let run = producer::ordinary(
            node,
            child,
            request(),
            &Control::new(start + CUTOFF, 0),
            clock,
        );
        assert_eq!(run.elapsed, Some(elapsed));
        assert_eq!(reads.get(), 3);
        if elapsed < CUTOFF {
            let header = assert_template(&run.result?.input, expected)?;
            assert_eq!(header.item_count, 0);
            assert_eq!(header.tx_count, 0);
            assert!(!run.discarded);
        } else {
            assert!(matches!(
                run.result,
                Err(Error::Interrupted(Interruption::Deadline))
            ));
            assert_eq!(run.interruption, Some(Interruption::Deadline));
            assert!(run.discarded);
        }
    }
    for (middle, end, discarded, calls) in [
        (start - TICK, start + TICK, false, 3),
        (
            start + Duration::from_secs(10),
            start + Duration::from_secs(1),
            true,
            3,
        ),
    ] {
        let samples = [start, middle, end];
        let reads = Cell::new(0);
        let run = producer::ordinary(
            node,
            child,
            request(),
            &Control::new(start + CUTOFF, 0),
            || {
                let index = reads.get();
                reads.set(index + 1);
                samples[index]
            },
        );
        assert!(matches!(
            run.result,
            Err(Error::Interrupted(Interruption::Clock))
        ));
        assert_eq!(run.interruption, Some(Interruption::Clock));
        assert_eq!(run.elapsed, None);
        assert_eq!(run.discarded, discarded);
        assert_eq!(reads.get(), calls);
    }
    Ok(())
}

#[test]
// The 480 s preparation window is a release measurement: the unoptimized CPU scorer cannot finish inside it.
#[cfg_attr(
    debug_assertions,
    ignore = "timing gate: run with cargo test --release"
)]
fn pilot_block_producer_phases() -> Result<()> {
    let cold_case = std::env::var(COLD_CASE).ok();
    if cold_case.is_none() {
        check_plan(&ParameterTable::default())?;
        check_input_and_meter()?;
        for case in ["transactions", "quality"] {
            let result = Command::new(std::env::current_exe()?)
                .args([
                    "--exact",
                    "pilot_block_producer_phases",
                    "--nocapture",
                    "--test-threads=1",
                ])
                .env(COLD_CASE, case)
                .output()?;
            print!("{}", String::from_utf8_lossy(&result.stdout));
            assert!(
                result.status.success(),
                "{case}: {}",
                String::from_utf8_lossy(&result.stderr)
            );
        }
    }

    let repo = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let spec = repo.join("spec");
    let trace = |name| -> Result<Value> {
        Ok(serde_json::from_slice(&fs::read(
            spec.join("traces").join(name),
        )?)?)
    };
    let genesis_trace = trace("00-genesis.json")?;
    let main = trace("01.json")?;
    let alt = trace("01-retry.json")?;
    let genesis = Genesis::decode_exact(&wire(&genesis_trace, "Genesis", None))?;
    let table = ParameterTable::decode_exact(&wire(&genesis_trace, "ParameterTable", None))?;
    let order = OrderParameters::from_table(&table)?;
    let docs = DEFINITION_PATHS.map(|name| fs::read(spec.join(name)).unwrap());
    let documents = GenesisDocuments::from_raw(
        &fs::read(spec.join("README.md"))?,
        docs.each_ref().map(Vec::as_slice),
    )?;
    documents.verify_source_revision(nacre_rules::SOURCE_REVISION)?;
    let pool = PoolCommitments::from_raw(
        &wire(&genesis_trace, "Pool", Some(genesis.pool)),
        &wire(&genesis_trace, "Suites", Some(genesis.guards)),
    )?;
    let bundle = GenesisBundle::build(
        genesis.network,
        genesis.time_ms,
        Profile::NacreTiny,
        &documents,
        &table,
        pool,
    )?;
    assert_eq!(bundle.genesis, genesis);
    let tokenizer = Arc::new(Tokenizer::load(
        std::env::var_os("NACRE_TEXT_TOKENIZER_DIR")
            .expect("set NACRE_TEXT_TOKENIZER_DIR to the tokenizer artifact directory"),
    )?);
    let root = support::TestDirectory::new("producer")?;
    let archive = root.path().join("archive");
    fs::create_dir(&archive)?;
    assert_eq!(
        fs::create_dir(&archive)
            .expect_err("reused cold archive")
            .kind(),
        std::io::ErrorKind::AlreadyExists,
    );
    let mut node = Coordinator::open(
        &archive,
        &bundle,
        &table,
        tokenizer,
        catalog(&genesis_trace),
        vec![],
        Check::All,
    )?;
    let append = |node: &mut Coordinator<_>, input: BlockInput| -> Result<()> {
        let header = BlockHeader::decode_exact(&input.header)?;
        assert_eq!(node.stage(input)?, header.id());
        node.follow([])?;
        assert_eq!(node.read(Select::Head)?.at().block_id, header.id());
        assert_eq!(node.tip().ledger.state().hash(), header.state);
        Ok(())
    };
    let request = |node: &Coordinator<_>, input: &BlockInput| -> Result<Child> {
        let header = BlockHeader::decode_exact(&input.header)?;
        Ok(Child {
            parent: node.read(Select::Head)?.snapshot(),
            payout: header.producer,
            time_ms: header.time_ms,
        })
    };
    if let Some(case) = cold_case {
        for height in 1..18 {
            append(&mut node, block(&main, height))?;
        }
        let expected = block(&main, 18);
        let child = request(&node, &expected)?;
        let (signed, trial) = scored_inputs(&main, 18, &order)?;
        let rules = CheckedScoreRules::check(genesis.rules, &bundle.rules, documents.formats())?;
        return check_cold_scored(
            &mut node,
            child,
            &expected,
            &bundle.zero_model,
            &trial,
            &signed,
            rules,
            &genesis_trace,
            &case,
        );
    }
    let first = block(&main, 1);
    check_ordinary(&node, request(&node, &first)?, &first, &main)?;
    append(&mut node, first)?;
    for height in 2..18 {
        append(&mut node, block(&main, height))?;
    }
    let rowless = block(&alt, 18);
    check_clock(&node, request(&node, &rowless)?, &rowless)?;

    let expected = block(&main, 18);
    let child = request(&node, &expected)?;
    let (signed, trial) = scored_inputs(&main, 18, &order)?;
    let rules = CheckedScoreRules::check(genesis.rules, &bundle.rules, documents.formats())?;
    let child_manifest = Manifest::decode(&wire(
        &main,
        "Manifest",
        Some(id(&main["blocks"][17]["model"])),
    ))?;
    let models = [&bundle.zero_model, &child_manifest];
    let selected_backend = check_scored(&node, child, &expected, models, &trial, &signed, rules);
    check_scored_budgets(&node, child, &expected, models, &trial, &signed)?;

    // Both branches were authenticated against their independently pinned
    // headers. The longer retry branch detaches the accepted model at 18.
    append(&mut node, expected.clone())?;
    assert_landing_budget(&node, &main["blocks"][17])?;
    let main_parent = node.read(Select::Head)?.snapshot();
    assert_eq!(node.stage(rowless)?, id(&alt["blocks"][17]["block"]));
    let sibling = block(&alt, 19);
    assert_eq!(node.stage(sibling)?, id(&alt["blocks"][18]["block"]));
    let switched = node.follow([])?;
    assert_eq!(switched.common_height, 17);
    assert_eq!(switched.detach, [main_parent.head.block_id]);
    assert_eq!(
        switched.attach,
        [
            id(&alt["blocks"][17]["block"]),
            id(&alt["blocks"][18]["block"])
        ]
    );
    let alternate = node.read(Select::Head)?.snapshot();
    assert_ne!(alternate.revision, main_parent.revision);
    assert_eq!(node.tip().release.point.model, genesis.zero_model);
    assert_eq!(node.tip().budget().total_work(), 0);
    assert_eq!(
        node.tip().ledger.state().hash(),
        id(&alt["blocks"][18]["state"])
    );

    let next = block(&alt, 20);
    let next_child = request(&node, &next)?;
    let records = &alt["blocks"][19]["inputs"]["registrations"];
    let retry_commitment = wire(&alt, "Commitment", Some(id(&records[0])));
    let transaction_budget = TransactionBudget {
        entries: 0,
        bytes: 0,
    };
    let reg = [&retry_commitment[..]];
    let prepared = producer::ordinary(
        &node,
        next_child,
        Ordinary {
            registrations: &reg,
            transactions: &[],
            registration_budget: TransactionBudget {
                entries: 1,
                bytes: retry_commitment.len(),
            },
            transaction_budget,
        },
        &Control::new(Instant::now() + CUTOFF, retry_commitment.len() as u128),
        Instant::now,
    );
    assert_template(&prepared.result?.input, &next)?;

    let stale = node.prepare_scored_block(
        main_parent,
        child.payout,
        child.time_ms,
        &trial,
        &[&signed],
        &expected.payloads,
    );
    assert!(matches!(stale, Err(Failure::WrongBranch)));
    let stale = CheckedWorkTemplate::prepare(
        &node,
        main_parent,
        child.payout,
        child.time_ms,
        CheckedWorkRequest::Scored {
            trial: &trial,
            signed: &[&signed],
            payloads: &expected.payloads,
            transactions: &[],
            budget: None,
        },
    );
    assert!(matches!(stale, Err(Failure::WrongBranch)));

    for height in 20..36 {
        append(&mut node, block(&alt, height))?;
    }
    let expected = block(&alt, 36);
    let child = request(&node, &expected)?;
    let (signed, trial) = scored_inputs(&alt, 36, &order)?;
    let reveals = [&signed[..]];
    let payload_bytes: u128 = expected
        .payloads
        .values()
        .map(|raw| raw.len() as u128)
        .sum();
    let baseline = bundle.zero_model.stats();
    let bytes = signed.len() as u128 + payload_bytes;
    let run = producer::scored_transactions(
        &node,
        child,
        ScoredTransactions {
            trial: &trial,
            reveals: &reveals,
            payloads: &expected.payloads,
            transactions: &[],
            budget: (
                ScoredBudget {
                    entries: 1,
                    signed_bytes: signed.len(),
                    detached_bytes: payload_bytes,
                    attempts: 1,
                    scratch_bytes: baseline.encoded_bytes * 2 + baseline.parameters * 4,
                },
                transaction_budget,
            ),
        },
        &Control::new(Instant::now() + CUTOFF, bytes),
        Instant::now,
    );
    let output = run.result?.expect("checked landing on the retry branch");
    assert_template(&output.input, &expected)?;
    append(&mut node, expected)?;
    assert_landing_budget(&node, &alt["blocks"][35])?;
    selected_backend
}

struct FailingProjection<'a> {
    binding: SnapshotBinding,
    placement: Placement,
    completed: &'a AtomicUsize,
    cancel: Option<Cancellation>,
}

struct FlatProjection(SnapshotBinding, Placement);

impl Projector for FlatProjection {
    fn project(
        &self,
        weights: ProjectionWeights<'_>,
        _: &[i32],
    ) -> nacre_scorer::Result<ProjectionOutput> {
        Ok(ProjectionOutput {
            values: vec![0; weights.rows],
            saturations: 0,
        })
    }

    fn scoring_binding(&self) -> Option<(SnapshotBinding, Placement)> {
        Some((self.0.clone(), self.1))
    }
}

#[allow(
    clippy::too_many_arguments,
    reason = "explicit fixture transaction fields"
)]
fn signed_transfer(
    net: Net,
    key: &HybridSecretKey,
    sender: Hash,
    account: &nacre_ledger::Account,
    recipient: Hash,
    offset: u64,
    amount: u128,
    base_rate: u128,
) -> Result<Vec<u8>> {
    let mut core = vec![1, 0];
    net.network_id().encode(&mut core);
    net.fork_id().encode(&mut core);
    sender.encode(&mut core);
    0u16.encode(&mut core);
    (account.lanes[0] + offset).encode(&mut core);
    core.push(0); // Master authority.
    let initial = if offset == 0 && account.auth.is_none() {
        Some(AuthRule::Single(Box::new(key.public_key()?)))
    } else {
        None
    };
    initial.encode(&mut core);
    base_rate.encode(&mut core);
    0u128.encode(&mut core);
    500_000u64.encode(&mut core);
    18u64.encode(&mut core);
    core.extend([0, 1, 0]); // No sponsor, one transfer.
    recipient.encode(&mut core);
    [0u8; 32].encode(&mut core);
    amount.encode(&mut core);
    core.push(0); // No memo.
    let purpose = SigningPurpose::Tx;
    let context = SigningContext::from_core(net, purpose, purpose.signer_role(), &core)?;
    let mut wire = vec![1, 0];
    wire.extend(&core);
    Proof::new(vec![key.sign(context.message())?])?.encode(&mut wire);
    wire.push(0); // No sponsor proof.
    Ok(wire)
}

#[allow(
    clippy::too_many_arguments,
    reason = "authenticated fixture inputs and selected case"
)]
fn check_cold_scored<S: CatalogSource>(
    node: &mut Coordinator<S>,
    child: Child,
    expected: &BlockInput,
    baseline: &Manifest,
    trial: &TrialProof,
    signed: &[u8],
    rules: CheckedScoreRules,
    genesis: &Value,
    case: &str,
) -> Result<()> {
    use ResourceKind::Work;

    let reveals = [signed];
    let payload_bytes: u128 = expected
        .payloads
        .values()
        .map(|wire| wire.len() as u128)
        .sum();
    let scored_bytes = signed.len() as u128 + payload_bytes;
    let execution = cpu_execution();
    let request = Scored {
        trial,
        reveals: &reveals,
        payloads: &expected.payloads,
        rules,
        execution,
        allowance: score_limits(baseline, execution),
    };
    let check_observations = |scoring: &producer::Scoring| {
        let workers = execution.workers.unwrap().get();
        assert_eq!(scoring.report.attempts.len(), workers * 2);
        for side in [ScoreSide::Baseline, ScoreSide::Child] {
            assert_eq!(
                scoring
                    .report
                    .attempts
                    .iter()
                    .filter(|attempt| attempt.endpoint.side == side && attempt.error.is_none())
                    .map(|attempt| attempt.shard.len())
                    .sum::<usize>(),
                1544,
            );
        }
        assert!(scoring.usage.completed.get(Work) > 0);
        assert_eq!(
            scoring.usage.completed.get(Work),
            scoring.usage.attempted.get(Work)
        );
        assert_eq!(scoring.usage.live, Amounts::default());
        assert_eq!(scoring.usage.held, Amounts::default());
        assert_eq!(
            scoring.usage.work_by_placement(scoring.requested).completed,
            scoring.usage.completed.get(Work)
        );
    };
    match case {
        #[cfg(target_os = "macos")]
        "metal" => {
            use ResourceKind::{
                DeviceBytes, DownloadBytes, DownloadCalls, PinnedBytes, SetupCalls, Submissions,
                UploadBytes, UploadCalls, Waits,
            };
            use nacre_scorer_metal::{MetalProjector, WarmStats};

            let placement = MetalProjector::system_placement(0)?;
            let execution = ScoreExecution {
                placement,
                workers: Some(NonZeroUsize::MIN),
                ..request.execution
            };
            // The projector admits native memory against the device's live
            // working set. Count every issued transfer, submission and wait.
            let allowance = [
                DeviceBytes,
                DownloadBytes,
                DownloadCalls,
                PinnedBytes,
                SetupCalls,
                Submissions,
                UploadBytes,
                UploadCalls,
                Waits,
            ]
            .into_iter()
            .fold(score_limits(baseline, execution), |limits, kind| {
                limits.with(kind, u128::MAX)
            });
            let run = producer::scored(
                node,
                child,
                Scored {
                    allowance,
                    execution,
                    ..request
                },
                &Control::new(Instant::now() + CUTOFF, scored_bytes),
                Instant::now,
                |input| {
                    let mut setup = WarmStats::default();
                    let projector = MetalProjector::new_metered(
                        input.weights,
                        input.meter.clone(),
                        input.placement,
                        &mut setup,
                    )?;
                    Ok(input.bind(projector))
                },
            );
            let scoring = run.scoring.expect("metered Metal score");
            let preview = run.result?.expect("Metal checked landing");
            assert_template(&preview.input, expected)?;
            assert_eq!(scoring.report.attempts.len(), 2);
            assert!(scoring.report.replays.is_empty());
            assert_eq!(scoring.report.fallbacks(), Default::default());
            for kind in [Submissions, Waits, UploadBytes, DownloadBytes] {
                assert!(scoring.usage.completed.get(kind) > 0, "{kind:?}");
                assert_eq!(
                    scoring.usage.attempted.get(kind),
                    scoring.usage.completed.get(kind)
                );
            }
            let final_replay = scoring.report.producer_replay.expect("final CPU replay");
            assert_eq!(final_replay.completed_rows, 1544);
            println!(
                "Cold Metal preparation pid={} elapsed={:?} score positions={} submissions={} waits={} upload_bytes={} download_bytes={} CPU replay={final_replay:?}",
                std::process::id(),
                run.elapsed,
                scoring.usage.work_by_placement(placement).completed,
                scoring.usage.completed.get(Submissions),
                scoring.usage.completed.get(Waits),
                scoring.usage.completed.get(UploadBytes),
                scoring.usage.completed.get(DownloadBytes),
            );
        }
        "quality" => {
            let run = producer::scored(
                node,
                child,
                Scored {
                    execution: ScoreExecution {
                        placement: Placement::Simulated { worker: 0 },
                        ..execution
                    },
                    ..request
                },
                &Control::new(Instant::now() + CUTOFF, scored_bytes),
                Instant::now,
                |input| Ok(input.bind(FlatProjection(input.weights.binding(), input.placement))),
            );
            assert!(run.result?.is_none(), "equal endpoint results fail quality");
            assert!(run.elapsed.is_some_and(|time| !time.is_zero()));
            let scoring = run.scoring.expect("rejected candidate observations");
            assert!(scoring.report.failure.is_none());
            assert!(scoring.report.producer_replay.is_none());
            let decision = scoring
                .report
                .last_producer_candidate
                .expect("checked candidate");
            assert!(!decision.quality_pass);
            assert!(!decision.accepted);
            check_observations(&scoring);
            println!(
                "Cold quality rejection pid={} elapsed={:?}",
                std::process::id(),
                run.elapsed
            );
        }
        "transactions" => {
            let key_data = genesis["test_only_keys"]
                .as_array()
                .unwrap()
                .iter()
                .find(|key| key["role"] == "producer")
                .unwrap();
            let key = HybridSecretKey::from_seeds(&id(&key_data["ml"]), &id(&key_data["ed"]))?;
            let sender = id(&key_data["account"]);
            let recipient = id(&genesis["test_only_keys"][0]["account"]);
            node.fixture_fund_published_accounts([(
                sender,
                nacre_ledger::Account::with_balance(100_000_000),
            )])?;
            let parent = node.read(Select::Head)?;
            let account = parent
                .ledger()
                .ledger()
                .account(sender)?
                .expect("funded producer");
            let net = Net::new(parent.at().network, parent.at().fork)?;
            let base_rate = parent.ledger().state().base_rate;
            assert!(account.balance / 8 > 500_000 * base_rate);
            let success = signed_transfer(
                net,
                &key,
                sender,
                &account,
                recipient,
                0,
                account.balance / 4,
                base_rate,
            )?;
            let revert = signed_transfer(
                net,
                &key,
                sender,
                &account,
                recipient,
                1,
                account.balance - account.balance / 8,
                base_rate,
            )?;
            let inputs = [&revert[..], &success[..]];
            let bytes = success.len() + revert.len();
            let stats = baseline.stats();
            let budget = (
                ScoredBudget {
                    entries: 1,
                    signed_bytes: signed.len(),
                    detached_bytes: payload_bytes,
                    attempts: 1,
                    scratch_bytes: stats.encoded_bytes * 2 + stats.parameters * 4,
                },
                TransactionBudget {
                    entries: inputs.len(),
                    bytes,
                },
            );
            let run = producer::scored_with_transactions(
                node,
                child,
                request,
                &inputs,
                budget,
                &Control::new(Instant::now() + CUTOFF, scored_bytes + bytes as u128),
                Instant::now,
                |input| Ok(input.bind(GroupProjector)),
            );
            assert_eq!(run.input_bytes, Some(scored_bytes + bytes as u128));
            assert!(run.elapsed.is_some_and(|time| !time.is_zero()));
            let (preview, transactions) = run.result?.expect("checked landing with transactions");
            let scoring = run
                .scoring
                .expect("selected CPU score and transaction observations");
            check_observations(&scoring);
            let replay = scoring.report.producer_replay.expect("final CPU replay");
            assert_eq!(replay.attempted_rows, 1544);
            assert_eq!(replay.completed_rows, 1544);
            assert!(!replay.elapsed.is_zero());
            let terms = nacre_ledger::SettlementParameters::from_checked_table(
                &parent.parameters().encode_to_vec(),
            )?;
            let policy = terms.authority_policy();
            let frames = [&success, &revert].map(|raw| {
                SignedTx::read(&mut Reader::new(raw), policy)
                    .unwrap()
                    .sibling_frame(net, 18)
                    .unwrap()
            });
            let header = BlockHeader::decode_exact(&preview.input.header)?;
            assert_eq!(header.tx_count, 2);
            assert_eq!(transactions.included, frames.map(|frame| frame.id));
            assert!(transactions.omitted.is_empty());
            assert_eq!(
                transactions
                    .receipts
                    .iter()
                    .map(|r| r.outcome)
                    .collect::<Vec<_>>(),
                [TransactionOutcome::Success, TransactionOutcome::Reverted(0)]
            );
            assert_eq!(
                header.tx_root,
                nacre_codec::merkle_root(&frames.map(|frame| frame.id))
            );
            assert_eq!(
                header.witness_root,
                nacre_codec::merkle_root(&frames.map(|frame| frame.witness))
            );
            assert_eq!(
                header.receipt_root,
                nacre_codec::merkle_root_iter(
                    transactions.receipts.iter().map(Encode::encode_to_vec)
                )
            );
            let reference = node
                .prepare_scored_transaction_block(
                    child.parent,
                    child.payout,
                    child.time_ms,
                    trial,
                    &reveals,
                    &expected.payloads,
                    &inputs,
                    Some(budget),
                )?
                .expect("reference CPU landing with transactions");
            assert_template(&preview.input, &reference.input)?;
            assert_eq!(transactions.receipts, reference.transactions.receipts);
            assert_eq!(
                preview.pair_root,
                BlockHeader::decode_exact(&expected.header)?.item_root
            );
            println!(
                "Cold scored transactions pid={} elapsed={:?}",
                std::process::id(),
                run.elapsed
            );
        }
        _ => return Err(format!("unknown cold producer fixture {case}").into()),
    }
    assert_eq!(node.read(Select::Head)?.snapshot(), child.parent);
    Ok(())
}

impl Projector for FailingProjection<'_> {
    fn project(
        &self,
        _: ProjectionWeights<'_>,
        _: &[i32],
    ) -> nacre_scorer::Result<ProjectionOutput> {
        Err(nacre_scorer::Error::Projection("test projector failure"))
    }

    fn scoring_binding(&self) -> Option<(SnapshotBinding, Placement)> {
        Some((self.binding.clone(), self.placement))
    }

    fn complete_attempt(&self) -> nacre_scorer::Result<()> {
        self.completed.fetch_add(1, Ordering::Relaxed);
        if let Some(cancel) = &self.cancel {
            cancel.cancel();
        }
        Ok(())
    }
}

fn score_limits(model: &Manifest, execution: ScoreExecution) -> Amounts {
    let model_bytes = model.stats().parameters * 4;
    let workers = execution.workers.expect("fixture worker request").get() as u128;
    let rows = execution.slab_rows.expect("fixture slab request").get() as u128;
    let memory = nacre_scorer::forward::prefill_memory(model.config());
    let row = 4 * nacre_scorer::V as u128
        + memory.per_context_id * nacre_scorer::T as u128
        + memory.per_sequence
        + memory.per_forward_row;
    let scratch = ((rows + 1) * row * workers).max(model_bytes);
    Amounts::default()
        .with(ResourceKind::Workers, workers)
        .with(ResourceKind::HostBytes, 8 * model_bytes + scratch)
        .with(ResourceKind::ScratchBytes, scratch)
        .with(ResourceKind::Work, u128::MAX)
}

fn cpu_execution() -> ScoreExecution {
    let workers = std::thread::available_parallelism().expect("fixture worker supply");
    ScoreExecution {
        placement: Placement::Cpu,
        families: ScoreFamilies::ALL,
        cpu_replay: false,
        workers: Some(workers),
        slab_rows: NonZeroUsize::new(32),
    }
}

fn assert_scored(
    output: &ScoredPreview,
    child: Child,
    expected: &BlockInput,
    baseline: Hash,
    draw: Hash,
) -> Result<()> {
    let header = assert_template(&output.input, expected)?;
    assert_eq!(output.parent, child.parent);
    assert_eq!(output.work_key, header.genesis);
    assert_eq!(output.draw, draw);
    assert_eq!(output.models, [baseline, header.model]);
    assert_eq!(output.pair_ids.len(), 1544);
    assert_eq!(
        (header.item_count, header.item_root),
        (1544, output.pair_root)
    );
    assert_eq!(output.pair_root, nacre_codec::merkle_root(&output.pair_ids));
    Ok(())
}

fn check_scored<S: CatalogSource>(
    node: &Coordinator<S>,
    child: Child,
    expected: &BlockInput,
    models: [&Manifest; 2],
    trial: &TrialProof,
    signed: &[u8],
    rules: CheckedScoreRules,
) -> Result<()> {
    use ResourceKind::{HostBytes, ScratchBytes, Work, Workers};

    let [model, _] = models;
    let reveals = [signed];
    let payload_bytes: u128 = expected
        .payloads
        .values()
        .map(|value| value.len() as u128)
        .sum();
    let bytes = signed.len() as u128 + payload_bytes;
    let initial_execution = cpu_execution();
    let workers = initial_execution.workers.unwrap().get();
    let limits = score_limits(model, initial_execution);
    let initial_request = Scored {
        trial,
        reveals: &reveals,
        payloads: &expected.payloads,
        rules,
        execution: initial_execution,
        allowance: limits,
    };
    let control = || Control::new(Instant::now() + CUTOFF, bytes);
    let cpu = |input: nacre_order::node::ProjectorInput<'_>| Ok(input.bind(GroupProjector));
    let measure_cpu = |child, allowance| {
        producer::scored(
            node,
            child,
            Scored {
                allowance,
                ..initial_request
            },
            &control(),
            Instant::now,
            cpu,
        )
    };
    let reveal = RevealCore::decode(&mut Reader::new(signed))?;
    let check_result = |output: &ScoredPreview| {
        assert_scored(output, child, expected, model.model_hash(), reveal.draw)
    };

    let run = measure_cpu(child, limits);
    if let Err(error) = &run.result {
        eprintln!(
            "CPU preparation at {:?} ({:?}): {error}",
            run.elapsed, run.interruption
        );
        if let Some(scoring) = &run.scoring {
            eprintln!(
                "CPU positions attempted {} completed {} failed {} workers {} first failure {:?}",
                scoring.usage.attempted.get(Work),
                scoring.usage.completed.get(Work),
                scoring.usage.failed.get(Work),
                scoring.report.attempts.len(),
                scoring.report.failure,
            );
        }
    }
    // Empty and unavailable candidates have different outcomes. Neither
    // receives the accepted model or the work of the preceding attempt.
    let none = BTreeMap::new();
    let omitted = producer::scored(
        node,
        child,
        Scored {
            reveals: &[],
            payloads: &none,
            ..initial_request
        },
        &control(),
        Instant::now,
        cpu,
    );
    assert!(omitted.result?.is_none());
    assert_eq!(
        omitted.scoring.expect("empty report").usage,
        Default::default()
    );
    let missing = producer::scored(
        node,
        child,
        Scored {
            payloads: &none,
            ..initial_request
        },
        &control(),
        Instant::now,
        cpu,
    );
    assert!(matches!(
        missing.result,
        Err(Error::Producer(Failure::Pending))
    ));
    assert_eq!(
        missing.scoring.expect("missing payload report").usage,
        Default::default()
    );

    let completed = AtomicUsize::new(0);
    let simulation = ScoreExecution {
        placement: Placement::Simulated { worker: 0 },
        cpu_replay: true,
        workers: NonZeroUsize::new(1),
        ..initial_execution
    };
    let simulate = |stop: bool| {
        let control = control();
        let cancellation = control.cancellation();
        producer::scored(
            node,
            child,
            Scored {
                execution: simulation,
                ..initial_request
            },
            &control,
            Instant::now,
            |input| {
                Ok(input.bind(FailingProjection {
                    binding: QuantizedWeights::binding(input.weights),
                    placement: input.placement,
                    completed: &completed,
                    cancel: stop.then(|| cancellation.clone()),
                }))
            },
        )
    };
    let stopped = simulate(true);
    let scoring = stopped.scoring.expect("recorded cancelled device attempt");
    assert_eq!(stopped.interruption, Some(Interruption::Cancelled));
    assert!(stopped.elapsed.is_some_and(|time| !time.is_zero()));
    assert!(matches!(
        stopped.result,
        Err(Error::Producer(Failure::Pending))
    ));
    assert!(matches!(
        scoring.report.failure,
        Some(nacre_scorer::Error::Resource(resource))
            if resource.cause == Cause::Cancelled && resource.phase == Phase::Replay
    ));
    assert!(scoring.report.replays.is_empty());
    assert_eq!(scoring.report.attempts.len(), 1);
    assert!(!scoring.report.attempts[0].stages.is_empty());
    let cancelled_work = scoring.usage.failed.get(Work);
    assert!(cancelled_work > 0);
    assert_eq!(scoring.usage.attempted.get(Work), cancelled_work);
    assert_eq!(scoring.usage.held, Amounts::default());
    assert_eq!(scoring.usage.live, Amounts::default());
    assert_eq!(completed.load(Ordering::Relaxed), 1);

    let baseline = run.result?.expect("accepted checked preview");
    check_result(&baseline)?;
    let observations = run.scoring.expect("two CPU endpoints");
    assert_eq!(observations.requested, Placement::Cpu);
    assert_eq!(observations.report.attempts.len(), 2 * workers);
    for (attempts, side) in observations
        .report
        .attempts
        .chunks(workers)
        .zip([ScoreSide::Baseline, ScoreSide::Child])
    {
        let mut next = 0;
        for attempt in attempts {
            assert_eq!(attempt.endpoint.side, side);
            assert_eq!(attempt.endpoint.draw, reveal.draw);
            assert_eq!(attempt.phase, Phase::Forward);
            assert_eq!(attempt.placement, Placement::Cpu);
            assert_eq!(attempt.shard.start, next);
            assert!(!attempt.shard.is_empty());
            next = attempt.shard.end;
            assert!(attempt.error.is_none());
        }
        assert_eq!(next, 1544);
    }
    assert_eq!(observations.report.quantization.len(), models.len());
    for ((binding, observation), model) in observations.report.quantization.iter().zip(models) {
        assert_eq!(binding.model(), model.model_hash());
        let mut bytes = 0;
        let mut largest = 0;
        for tensor in model.tensors() {
            for (index, digest) in tensor.chunks().iter().enumerate() {
                let elements = tensor.geometry().chunk_elements(index)?;
                if *digest != nacre_store::zero_hash(elements)? {
                    bytes += (elements * 4) as u128;
                    largest = largest.max(elements * 4);
                }
            }
        }
        assert_eq!(observation.raw_field_bytes, bytes);
        assert_eq!(observation.peak_raw_field_bytes, largest);
        assert!(observation.resident_weight_bytes > 0);
    }
    assert!(observations.report.replays.is_empty());
    assert_eq!(observations.report.fallbacks(), Default::default());
    let usage = observations.usage;
    let demand = usage.attempted.get(Work);
    assert_eq!(demand, 2 * cancelled_work);
    assert_eq!(usage.completed.get(Work), demand);
    assert_eq!(usage.failed.get(Work), 0);
    assert_eq!(usage.peak_held.get(Workers), workers as u128);
    assert!(usage.peak_live.get(HostBytes) > 0);
    assert!(usage.peak_held.get(ScratchBytes) > 0);
    assert_eq!(usage.held, Amounts::default());
    assert_eq!(usage.live, Amounts::default());
    assert!(run.unavailable.contains(&Unavailable::ProducerIoAndScratch));
    println!(
        "CPU preparation elapsed {:?} positions {demand} host held {} host live {} scratch held {} workers {}",
        run.elapsed,
        usage.peak_held.get(HostBytes),
        usage.peak_live.get(HostBytes),
        usage.peak_held.get(ScratchBytes),
        usage.peak_held.get(Workers)
    );

    // The limit spans both endpoints. With one credit missing the baseline
    // remains charged even though no child may be exposed.
    for available in [demand - 1, demand, demand + 1] {
        let run = measure_cpu(child, limits.with(Work, available));
        let scoring = run.scoring.expect("score work observation");
        if available < demand {
            assert!(matches!(
                scoring.report.failure,
                Some(nacre_scorer::Error::Resource(error))
                    if error.kind == Work && error.cause == Cause::Limit && error.used == demand / 2
            ));
            assert!(matches!(run.result, Err(Error::Producer(Failure::Pending))));
            assert_eq!(scoring.usage.attempted.get(Work), demand / 2);
            assert_eq!(scoring.report.attempts.len(), workers);
        } else {
            check_result(&run.result?.expect("complete score under measured budget"))?;
            assert_eq!(scoring.usage.attempted.get(Work), demand);
        }
        assert_eq!(scoring.usage.held, Amounts::default());
    }

    for kind in [ScratchBytes, Workers] {
        let required = usage.peak_held.get(kind);
        for available in [required - 1, required, required + 1] {
            let run = measure_cpu(child, limits.with(kind, available));
            let scoring = run.scoring.expect("scoring reservation observation");
            if available < required {
                assert!(
                    matches!(
                        scoring.report.failure,
                        Some(nacre_scorer::Error::Resource(error))
                            if error.kind == kind && error.cause == Cause::Limit
                    ),
                    "{kind:?} at {available}"
                );
                assert!(matches!(run.result, Err(Error::Producer(Failure::Pending))));
                assert!(scoring.usage.attempted.get(Work) <= demand / 2);
                assert_eq!(
                    scoring.usage.attempted.get(Work),
                    scoring.usage.completed.get(Work)
                );
            } else {
                check_result(
                    &run.result?
                        .expect("complete score with the measured reservation"),
                )?;
                assert_eq!(scoring.usage.attempted.get(Work), demand);
            }
            assert_eq!(scoring.usage.held, Amounts::default());
        }
    }

    let late = measure_cpu(
        Child {
            time_ms: 0,
            ..child
        },
        limits,
    );
    assert!(matches!(
        late.result,
        Err(Error::Producer(Failure::Encoding(
            nacre_codec::Error::InvalidValue("block median time")
        )))
    ));
    let scoring = late.scoring.expect("late rejection scoring");
    assert_eq!(scoring.report.attempts.len(), 2 * workers);
    assert_eq!(scoring.usage.completed.get(Work), demand);
    assert_eq!(scoring.usage.held, Amounts::default());
    assert!(late.elapsed.is_some_and(|time| !time.is_zero()));
    assert_eq!(node.read(Select::Head)?.snapshot(), child.parent);
    println!(
        "Late rejection elapsed {:?} positions {demand}",
        late.elapsed
    );

    let run = simulate(false);
    let scoring = run.scoring.expect("recorded device attempt and CPU replay");
    assert_eq!(scoring.usage.held, Amounts::default());
    assert_eq!(scoring.usage.live, Amounts::default());
    assert!(run.elapsed.is_some_and(|time| !time.is_zero()));
    check_result(&run.result?.expect("CPU replay checked template"))?;
    assert_eq!(scoring.report.replays.len(), 2);
    assert_eq!(scoring.usage.failed.get(Work), demand);
    assert!(scoring.usage.completed.get(Work) >= demand);
    assert_eq!(completed.load(Ordering::Relaxed), 3);
    // Calibration is charged when admitted. The meter also preserves
    // both failed device attempts even though CPU replay succeeded.
    assert_eq!(
        scoring.usage.attempted.get(Work),
        scoring.usage.completed.get(Work) + scoring.usage.failed.get(Work)
    );
    let cpu = scoring.usage.work_by_placement(Placement::Cpu);
    let device = scoring.usage.work_by_placement(simulation.placement);
    assert_eq!(cpu.completed, scoring.usage.completed.get(Work));
    assert_eq!(device.failed, demand);
    assert_eq!(
        cpu.attempted + device.attempted,
        scoring.usage.attempted.get(Work)
    );
    let replay = scoring
        .report
        .producer_replay
        .expect("final CPU replay after scored fallback");
    assert_eq!((replay.attempted_rows, replay.completed_rows), (1544, 1544));

    assert_eq!(node.read(Select::Head)?.snapshot(), child.parent);
    Ok(())
}

fn check_scored_budgets<S: CatalogSource>(
    node: &Coordinator<S>,
    child: Child,
    expected: &BlockInput,
    [model, candidate]: [&Manifest; 2],
    trial: &TrialProof,
    signed: &[u8],
) -> Result<()> {
    let payload_bytes: u128 = expected
        .payloads
        .values()
        .map(|value| value.len() as u128)
        .sum();
    // Fixed-shape edit, no nonzero fields in the baseline, and the anchor and
    // live parent share a manifest. Price the complete two-manifest reservation.
    assert!(
        model
            .fields()
            .iter()
            .all(|(hash, bytes)| nacre_store::zero_hash(*bytes).unwrap() == *hash)
    );
    let scratch = model.stats().encoded_bytes
        + candidate.stats().encoded_bytes
        + candidate.stats().parameters * 4;
    let duplicates = [signed, signed];
    let budget = ScoredBudget {
        entries: duplicates.len(),
        signed_bytes: 2 * signed.len(),
        detached_bytes: payload_bytes,
        attempts: 1,
        scratch_bytes: scratch,
    };
    let malformed: &[&[u8]] = &[&[0], &[1, 0]];
    let transaction_budget = TransactionBudget {
        entries: malformed.len(),
        bytes: malformed.iter().map(|record| record.len()).sum(),
    };
    let measure = |child, limits, transactions| {
        producer::scored_transactions(
            node,
            child,
            ScoredTransactions {
                trial,
                reveals: &duplicates,
                payloads: &expected.payloads,
                transactions: malformed,
                budget: (limits, transactions),
            },
            &Control::new(
                Instant::now() + CUTOFF,
                budget.signed_bytes as u128 + payload_bytes + transaction_budget.bytes as u128,
            ),
            Instant::now,
        )
    };
    let late = measure(
        Child {
            time_ms: 0,
            ..child
        },
        budget,
        transaction_budget,
    );
    assert!(matches!(
        late.result,
        Err(Error::Producer(Failure::Encoding(
            nacre_codec::Error::InvalidValue("block median time")
        )))
    ));
    assert!(late.elapsed.is_some_and(|time| !time.is_zero()));
    assert_eq!(node.read(Select::Head)?.snapshot(), child.parent);
    println!("Budgeted CPU late rejection elapsed {:?}", late.elapsed);
    let mut extra_payloads = expected.payloads.clone();
    assert!(extra_payloads.insert([0; 32], Vec::new()).is_none());
    for entries in [1, 2, 3] {
        // Isolate detached entry admission from signed entry admission.
        // Without any signed reveal there is no candidate to score.
        let result = node.prepare_scored_transaction_block(
            child.parent,
            child.payout,
            child.time_ms,
            trial,
            &[],
            &extra_payloads,
            &[],
            Some((
                ScoredBudget { entries, ..budget },
                TransactionBudget {
                    entries: 0,
                    bytes: 0,
                },
            )),
        );
        if entries == 1 {
            assert!(matches!(
                result,
                Err(Failure::StagingCapacity("detached reveal entries"))
            ));
        } else {
            assert!(result?.is_none());
        }
    }
    for (name, exact) in [
        ("signed reveal intake", budget.entries as u128),
        ("signed reveal bytes", budget.signed_bytes as u128),
        ("detached reveal bytes", budget.detached_bytes),
        ("scoring attempts", budget.attempts as u128),
        ("scored model scratch", budget.scratch_bytes),
    ] {
        for available in [exact - 1, exact, exact + 1] {
            let mut limits = budget;
            match name {
                "signed reveal intake" => limits.entries = available.try_into()?,
                "signed reveal bytes" => limits.signed_bytes = available.try_into()?,
                "detached reveal bytes" => limits.detached_bytes = available,
                "scoring attempts" => limits.attempts = available.try_into()?,
                "scored model scratch" => limits.scratch_bytes = available,
                _ => unreachable!(),
            }
            let run = measure(child, limits, transaction_budget);
            if available < exact {
                let owner = if name == "signed reveal bytes" {
                    "signed reveal intake"
                } else {
                    name
                };
                assert!(
                    matches!(run.result, Err(Error::Producer(Failure::StagingCapacity(label))) if label == owner),
                    "{name} {available}"
                );
            } else {
                let template = run.result?.expect("budgeted full comparison");
                assert_template(&template.input, expected)?;
                assert_eq!(
                    template.transactions.omitted,
                    [(0, Omission::Framing), (1, Omission::Framing)]
                );
                if name == "scored model scratch" && available == exact {
                    println!(
                        "Budgeted CPU preparation elapsed {:?} scratch allowance {exact}",
                        run.elapsed
                    );
                }
            }
        }
    }
    Ok(())
}
