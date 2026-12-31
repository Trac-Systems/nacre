use std::time::Duration;
#[cfg(unix)]
use std::{fs, sync::Arc};

#[cfg(unix)]
use nacre_crypto::Net;
use nacre_model::{Config, GrowthAxis, LayerConfig};
use nacre_order::node::{BudgetStatus, DeliveryPoints, OperationDelivery};
#[cfg(unix)]
use nacre_order::node::{Check, Coordinator, Select};
use nacre_rules::{
    WORK_LIGHT_CACHE_BYTES, WORK_LIGHT_VM_BYTES, WorkKeyObservation, WorkTiming, WorkVmObservation,
    WorkVmSample, capacity::ScoreDeliveryTerms,
};
use nacre_store::{Manifest, Point, Release};
use serde_json::Value as Json;
#[cfg(unix)]
use serde_json::json;
#[cfg(unix)]
use tokio::net::UnixStream;

use super::*;

#[test]
fn payload_size_uses_landing_minima_and_remaining_package_space() {
    use nacre_edit::DeliveryExponents;

    let unit = nacre_edit::Limits::production();
    let limit = 1u64 << 32;
    for (anchor, parent) in [(0, 1), (1, 0), (1, 1)] {
        let exponents = Exponents {
            data: parent,
            ..Exponents::default()
        };
        let frozen = Exponents {
            data: anchor,
            ..Exponents::default()
        };
        let active = unit.scale_delivery(DeliveryExponents {
            data: exponents.landing(frozen).data,
            ..DeliveryExponents::default()
        });
        let ceiling = limit << anchor.min(parent);
        for length in [ceiling - 1, ceiling, ceiling + 1] {
            assert_eq!(
                payload_size(length, &active, 0, 65 << 20),
                if length <= ceiling {
                    Ok(length + 40)
                } else {
                    Err(Code::TooLarge)
                },
            );
        }
        assert_eq!(payload_size(ceiling - 1, &active, 1, 0), Ok(ceiling + 39));
        assert_eq!(payload_size(ceiling, &active, 1, 0), Err(Code::TooLarge));
    }
    assert_eq!(payload_size(limit + 1, &unit, 0, 0), Err(Code::TooLarge));
    let huge = unit.scale_delivery(DeliveryExponents {
        data: 128,
        ..DeliveryExponents::default()
    });
    assert_eq!(huge.values, u128::MAX);
    assert_eq!(
        payload_size(limit, &huge, u128::MAX, 0),
        Err(Code::TooLarge)
    );
    assert_eq!(
        payload_size(limit, &huge, 0, u64::MAX - limit + 1),
        Err(Code::TooLarge)
    );
    assert_eq!(
        payload_size(u64::MAX - 39, &huge, 0, 0),
        Err(Code::TooLarge)
    );
}
#[cfg(unix)]
use crate::local::{daemon::Options, page::Pager, roots::Root};
#[cfg(unix)]
use crate::{
    local::{
        admit::{Admission, Hosting},
        auth::{Auth, Peer},
        connection,
        fixture_daemon::fixture::{TempTree, copy_tokenizer, write_node_definition},
        journal::Journal,
        private,
    },
    status::local_definition,
};

#[cfg(unix)]
use crate::local::fixture_archive as archive;

#[cfg(unix)]
async fn exchange(admission: &Admission<Node>, path: &str, credential: &str, body: &Json) -> Json {
    let (client, server) = UnixStream::pair().unwrap();
    let peer = Peer::from_host_unix(&server).unwrap();
    let body = body.to_string();
    let (reply, ()) = tokio::join!(
        connection::exchange(client, path, credential, body.as_bytes()),
        connection::serve_one(admission, server, "localhost", Some(peer)),
    );
    serde_json::from_slice(&reply.unwrap().body).unwrap()
}

#[test]
fn founding_payload_ceiling_counts_streamed_bytes() {
    use std::io::{self, Read, Write};

    struct Count(u64);

    impl Write for Count {
        fn write(&mut self, data: &[u8]) -> io::Result<usize> {
            self.0 += data.len() as u64;
            Ok(data.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    let unit = nacre_edit::Limits::production();
    let ceiling = 1u64 << 32;
    for length in [ceiling - 1, ceiling, ceiling + 1] {
        let mut counted = Count(0);
        let result = payload_size(length, &unit, 0, 0).and_then(|_| {
            let mut input = io::repeat(0).take(length);
            crate::local::private::copy_exact(&mut input, &mut counted, length, None)
                .map_err(crate::local::private::edit_io_code)
        });
        if length <= ceiling {
            assert_eq!(result, Ok(()));
            assert_eq!(counted.0, length);
        } else {
            assert_eq!(result, Err(Code::TooLarge));
            assert_eq!(counted.0, 0);
        }
    }
}

fn find<'a>(items: &'a [Json], name: &str) -> &'a Json {
    items
        .iter()
        .find(|row| row["name"] == name)
        .unwrap_or_else(|| panic!("missing {name}"))
}

#[cfg(unix)]
#[tokio::test]
async fn checked_archive_pages_through_the_admitted_owner() {
    let tree = TempTree::new();
    let data = tree.0.join("data");
    let config = tree.0.join("config");
    for path in [&data, &config] {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    write_node_definition(&data);
    copy_tokenizer(&data);
    let root = Root::approve_data(data.to_str().unwrap()).unwrap();
    let (bundle, table, objects, definition) = local_definition(&root).unwrap();
    let at = archive::publish(
        &data,
        &archive::bundle(&bundle.genesis),
        nacre_replay::Stage::MainOne,
        1..=18,
    );
    let tokenizer = Arc::new(nacre_text::Tokenizer::load(data.join("tokenizer")).unwrap());
    let node = Coordinator::open(
        &data,
        &bundle,
        &table,
        Arc::clone(&tokenizer),
        objects,
        vec![],
        Check::Sample,
    )
    .unwrap();
    let node = Node(
        node,
        Pager::new().unwrap(),
        root.clone(),
        Options {
            kind: "full",
            check: Some(Check::Sample),
            home_router: false,
            relay: false,
        },
        definition,
        crate::local::obligations::Obligations::open(&root).unwrap(),
        crate::local::stop::Stop::new(),
        crate::local::jobs::Jobs::open_checked(&root).unwrap(),
        Default::default(),
        crate::local::source::diagnostics::node::Probes::new(data.join("model")),
        crate::local::source::check::node::Checks::new(
            data.join("model"),
            bundle.rules.clone(),
            nacre_rules::GenesisDocuments::pinned()
                .unwrap()
                .formats()
                .clone(),
        ),
        crate::local::source::install::Models::new(&data),
        None,
        crate::local::training_host::TrainingHost::open(&root).unwrap(),
        Default::default(),
        crate::local::chat::Chat::new(tokenizer, data.join("model")),
        crate::local::daemon::open_network(&root).unwrap(),
        crate::local::follow::Follow::open(&root, &data, bundle.genesis.hash()).unwrap(),
        crate::local::upgrades::Governance::open(&root).unwrap(),
        crate::local::service_host::ServiceHost::open(&root, None).unwrap(),
        crate::local::session::Sessions::open(&root).unwrap(),
        Default::default(),
        Default::default(),
        Default::default(),
    )
    .sample_budget();
    let expected = node
        .0
        .read(Select::At(at))
        .unwrap()
        .budget_status()
        .unwrap();
    let sample = node.1.budget_observation.as_ref().unwrap();
    let sampled_at = sample
        .memory
        .sampled_at
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis();
    let held = sample.held_work_memory;
    let genesis = node.0.read(Select::Height(0)).unwrap();
    let status = super::super::status::local(&node, &genesis).unwrap();
    let response = OperationCodec::new("node/status")
        .unwrap()
        .encode_result(&status)
        .unwrap();
    let response: Json = serde_json::from_slice(&response).unwrap();
    let status = &response["data"];
    assert_eq!(status["lag"], "18");
    assert_eq!(status["verified"]["height"], "0");
    assert_eq!(
        status["work"]["key"].as_str(),
        Some(
            blake3::Hash::from_bytes(genesis.at().block_id)
                .to_hex()
                .as_str()
        )
    );
    let config = Root::test_approved(&config);
    private::replace(
        &config,
        "grants.json",
        json!({"version":1,"grants":[
            {"client":"cli","principal":"operator","network":at.network,"fork":at.fork,
             "operations":["chain/head",OPERATION]},
        ]})
        .to_string()
        .as_bytes(),
    )
    .unwrap();
    let auth = Auth::start(&root, config, Net::new(at.network, at.fork).unwrap()).unwrap();
    let bootstrap = Auth::read_bootstrap(&root).unwrap();
    let admission = Admission::new(
        auth,
        Journal::open(&root).unwrap(),
        node,
        Hosting::Standalone,
    );
    let attach = |operation| {
        json!({"principal":"operator","client":"cli","network":at.network,
        "fork":at.fork,"operations":[operation],"seconds":60})
    };
    let handle = exchange(
        &admission,
        "/v1/auth/attach",
        &bootstrap,
        &attach(OPERATION),
    )
    .await;
    let denied = exchange(
        &admission,
        "/v1/auth/attach",
        &bootstrap,
        &attach("chain/head"),
    )
    .await;

    assert_eq!(handle["ok"], true, "{handle}");
    assert_eq!(denied["ok"], true, "{denied}");

    // The operation has no dependency on the files used to launch the daemon.
    fs::remove_file(data.join("genesis.nbe")).unwrap();
    let path = "/v1/compute/budget";
    let args = json!({"source":{"head":true},"limit":1});
    let refused = exchange(
        &admission,
        path,
        denied["data"]["handle"].as_str().unwrap(),
        &args,
    )
    .await;
    assert_eq!(refused["error"]["code"], "permission-denied");
    let handle = handle["data"]["handle"].as_str().unwrap();
    let mut assembled = Vec::new();
    for limit in [100, 1] {
        let mut req = json!({"source":{"head":true},"limit":limit});
        let mut items = Vec::new();
        loop {
            let reply = exchange(&admission, path, handle, &req).await;
            assert_eq!(reply["ok"], true, "{reply}");
            let page = reply["data"]["items"].as_array().unwrap();
            assert!(!page.is_empty() && page.len() <= limit);
            items.extend_from_slice(page);
            let cursor = &reply["data"]["next_cursor"];
            if cursor.is_null() {
                break;
            }
            req["cursor"] = cursor.clone();
        }
        if limit == 100 {
            assembled = items;
        } else {
            // Process-local RandomX and proof-check measurements move while
            // other tests in this process check proofs. Every pinned metric
            // must page identically.
            let pinned = |items: &[serde_json::Value]| -> Vec<serde_json::Value> {
                items
                    .iter()
                    .filter(|metric| {
                        let name = metric["name"].as_str().unwrap_or_default();
                        !name.starts_with("randomx.current.") && name != "audit.proofs-checked"
                    })
                    .cloned()
                    .collect()
            };
            assert_eq!(pinned(&items), pinned(&assembled));
        }
    }

    let read = |name| {
        find(&assembled, name)["value"]
            .as_str()
            .unwrap()
            .parse::<u128>()
            .unwrap()
    };
    assert_eq!(assembled[0]["at"]["height"], "18");
    let next = find(&assembled, "work.next-score-budget");
    assert_eq!(next["at"], assembled[0]["at"]);
    assert_eq!(next["unit"], RAW);
    assert_eq!(
        read("work.next-score-budget"),
        ScaledLimit::new(expected.parameters.score_unit, expected.exponents.score).charge_limit()
    );
    assert_eq!(read("work.headroom"), expected.selected.headroom());
    assert_eq!(read("work.endpoint.0.actual"), expected.endpoint_work[0]);
    assert_eq!(
        read("work.endpoint.0.reserved"),
        expected.endpoint_reservations[0]
    );
    assert_eq!(read("work.forward-reserve"), expected.forward);
    assert_eq!(
        read("work.protected-service-reserve"),
        expected.protected_service
    );
    assert_eq!(
        read("checks.actual"),
        expected.checks.unwrap().local_work.unwrap()
    );
    assert_eq!(
        read("delivery.comparison.1.operation.1.effective"),
        expected.operation_delivery[0].effective_bytes
    );
    assert_eq!(
        read("delivery.comparison.1.operation.1.encoded"),
        expected.operation_delivery[0].encoded_bytes
    );
    assert_eq!(read("model.H"), expected.manifest.config().h as u128);
    assert_eq!(
        read("model.mtp.h"),
        expected.manifest.config().mtp.h as u128
    );
    assert_eq!(
        find(&assembled, "model.adapter-version.not-applicable")["unit"],
        "boolean"
    );
    assert_eq!(read("audit.lag"), 0);
    assert_eq!(read("process.startup.sample-time"), sampled_at);
    match held {
        Some(bytes) => assert_eq!(read("process.startup.held-work-memory"), bytes),
        None => assert_eq!(read("process.startup.held-work-memory.unmeasured"), 1),
    }
    assert_eq!(read("scorer.hardware-throughput.unmeasured"), 1);
}

#[test]
fn budget_reports_held_memory_and_failed_work_for_the_sampled_key() {
    let at = At {
        network: 1,
        fork: 0,
        height: 2048,
        block_id: [1; 32],
    };
    let key = [2; 32];
    let ready = WorkVmSample {
        state: WorkVmState::Ready,
        sampled_at: UNIX_EPOCH,
        preparation: Some(Duration::from_nanos(5)),
        timing: Some(WorkTiming {
            attempts: 1,
            hashes: 0,
            elapsed: Duration::from_nanos(7),
        }),
    };
    let work = KeyedWork::new(
        key,
        WorkKeyObservation {
            cache_bytes: WORK_LIGHT_CACHE_BYTES,
            vms: vec![
                WorkVmObservation {
                    lifetime: 1,
                    charged_bytes: WORK_LIGHT_VM_BYTES,
                    sample: ready,
                },
                WorkVmObservation {
                    lifetime: 2,
                    charged_bytes: WORK_LIGHT_VM_BYTES,
                    sample: WorkVmSample {
                        state: WorkVmState::Preparing,
                        sampled_at: UNIX_EPOCH + Duration::from_secs(1),
                        preparation: None,
                        timing: None,
                    },
                },
            ],
        },
    );
    let cache_bytes = u128::from(WORK_LIGHT_CACHE_BYTES);
    let vm_bytes = 2 * u128::from(WORK_LIGHT_VM_BYTES);
    let held_bytes = 2 * cache_bytes + vm_bytes;
    let mut observation = Observation {
        work: Some(work),
        memory: Sample {
            value: None,
            sampled_at: UNIX_EPOCH,
        },
        held_work_memory: Some(held_bytes),
    };
    let metrics = |hash, observation: &Observation| {
        let mut out = Metrics::new(at, 0, usize::MAX);
        observation_metrics(
            1,
            NextWorkKey {
                height: Some(1984),
                hash,
            },
            Some(observation),
            &mut out,
        );
        out.items
            .into_iter()
            .map(|row| {
                let row = row.as_object().unwrap();
                (
                    row["name"].as_str().unwrap().to_owned(),
                    row["value"].as_str().unwrap().parse::<u128>().unwrap(),
                )
            })
            .collect::<std::collections::BTreeMap<_, _>>()
    };
    let items = metrics(Some(key), &observation);
    assert_eq!(items["audit.lag"], 1);
    assert_eq!(items["randomx.next-key-height"], 1984);
    assert_eq!(items["randomx.startup.ready"], 1);
    assert_eq!(items["randomx.startup.hash-attempts"], 1);
    assert_eq!(items["randomx.startup.hash-successes"], 0);
    assert_eq!(items["randomx.startup.engine-time"], 7);
    assert_eq!(items["randomx.startup.cache-bytes"], cache_bytes);
    assert_eq!(items["randomx.startup.vm-bytes"], vm_bytes);
    assert_eq!(items["process.startup.held-work-memory"], held_bytes);
    assert_eq!(items["process.startup.peak-rss.unmeasured"], 1);

    for selected in [Some([3; 32]), None] {
        let items = metrics(selected, &observation);
        for name in [
            "randomx.startup.unmeasured",
            "randomx.startup.hash-attempts.unmeasured",
            "randomx.startup.hash-successes.unmeasured",
            "randomx.startup.cache-bytes.unmeasured",
            "randomx.startup.vm-bytes.unmeasured",
        ] {
            assert_eq!(items[name], 1, "{name}");
        }
        assert_eq!(items["process.startup.held-work-memory"], held_bytes);
    }

    observation.held_work_memory = Some(0);
    assert_eq!(
        metrics(None, &observation)["process.startup.held-work-memory"],
        0
    );
    observation.held_work_memory = None;
    assert_eq!(
        metrics(None, &observation)["process.startup.held-work-memory.unmeasured"],
        1
    );
}

#[test]
fn metric_records_preserve_wide_limits_points_and_block_local_geometry() {
    let mut config = Config::nacre()
        .grown(None, GrowthAxis::Residual, 768)
        .unwrap();
    let mut appended = config.layers[config.n - 4].clone();
    appended.bypass = true;
    config.layers.push(appended);
    config.n += 1;
    let LayerConfig { feed_forward, .. } = &mut config.mtp;
    let nacre_model::FeedForward::Moe { slots, .. } = feed_forward else {
        unreachable!()
    };
    slots[0].enabled = false;
    let manifest = Manifest::zero(config).unwrap();
    let model = manifest.model_hash();
    let at = Release::new(
        u32::from_le_bytes(*b"NT1\0"),
        0,
        [1; 32],
        Point { height: 7, model },
    )
    .unwrap();
    let axes = Exponents {
        score: 130,
        data: 6,
        positions: 5,
        registration: 4,
    };
    let report = BudgetReport {
        at,
        pinned: 6,
        selected: BudgetStatus {
            live: axes,
            frozen: Some(axes),
            effective: Exponents { score: 127, ..axes },
            live_budget: u128::MAX,
            landing_budget: u128::MAX,
            regular_work: 3,
            position_work: 1 << 30,
            auxiliary_work: 2,
            denominator: Some(ScoreDeliveryTerms {
                recovery: true,
                denominator: ScaledLimit::new(1, 129),
            }),
            points: [5, 6, 7, 8],
            ..BudgetStatus::default()
        },
        parameters: Default::default(),
        exponents: Exponents::default(),
        endpoint_work: vec![1, 2],
        endpoint_reservations: vec![10, 20],
        available_package_parts: None,
        forward: 100,
        protected_service: 5,
        delivery: Default::default(),
        registered: 2,
        operation_delivery: [OperationDelivery {
            comparison: 1,
            operation: 1,
            effective_bytes: 8,
            encoded_bytes: 4,
        }]
        .into(),
        mode: ScoreMode::Backed { amount: 10 },
        matured_through: 0,
        next_update: Some(168),
        window_points: DeliveryPoints {
            full: [1, 2, 3, 4],
            backed: [5, 6, 7, 8],
        },
        previous_window_points: None,
        checks: Some(BudgetChecks {
            ordinary_q: 1,
            checked_pairs: Some(1),
            checked_rows: Some(50),
            sampled_classes: Some([30, 2, 16, 2]),
            sample_quotas: Some([30, 2, 16, 2]),
            pair_reservations: 100,
            reserved_work: 101,
            local_work: Some(30),
        }),
        dispute_deadline: Some(31),
        manifest,
    };
    let mut out = Metrics::new(at.into(), 0, usize::MAX);
    budget_metrics(&report, u128::MAX, &mut out);
    geometry::metrics(&report.manifest, &mut out);
    operation_metrics(&report, &mut out);
    let encoded = OperationCodec::new(OPERATION).unwrap();
    let items = out
        .items
        .into_iter()
        .map(|value| {
            let page = super::super::page::Page {
                items: vec![value],
                next_cursor: None,
            };
            let bytes = encoded.encode_result(&page.into_value()).unwrap();
            serde_json::from_slice::<Json>(&bytes).unwrap()["data"]["items"][0].clone()
        })
        .collect::<Vec<_>>();
    for phase in ["live", "frozen", "landing"] {
        for (axis, exp, unit) in [
            ("score", if phase == "landing" { 127 } else { 130 }, RAW),
            ("data", 6, "bytes"),
            ("positions", 5, "positions"),
            ("registration", 4, "registrations"),
        ] {
            let prefix = format!("capacity.{phase}.{axis}");
            assert_eq!(
                find(&items, &format!("{prefix}.exponent"))["value"],
                exp.to_string()
            );
            assert_eq!(find(&items, &format!("{prefix}.coefficient"))["unit"], unit);
        }
    }
    for (name, value, unit) in [
        ("work.production.actual", "1073741829", RAW),
        ("work.auxiliary", "2", RAW),
        ("work.next-score-budget.high64", "18446744073709551615", RAW),
        ("work.next-score-budget.low64", "18446744073709551615", RAW),
        ("work.endpoint.1.actual", "2", RAW),
        ("work.endpoint.1.reserved", "20", RAW),
        ("capacity.live.score.coefficient", "720000000000000", RAW),
        ("delivery.score.denominator.exponent", "129", "power-of-two"),
        ("delivery.score.recovery", "1", "boolean"),
        ("points.block.backed.registration", "8", "points"),
        ("points.current.full.score", "1", "points"),
        ("points.current.backed.score", "5", "points"),
        ("checks.q", "1", "comparisons"),
        ("checks.sampled.graded", "16", "rows-per-comparison"),
        ("checks.actual", "30", CHECK),
        ("checks.reserved", "101", CHECK),
        ("audit.dispute-deadline", "31", "work-height"),
        ("model.H", "768", "channels"),
        ("model.layer.0.h", "512", "channels"),
        ("model.layer.0.attention.r", "512", "channels"),
        ("model.layer.16.bypass", "1", "boolean"),
        ("model.mtp.attention.k", "128", "channels"),
        ("model.mtp.experts.allocated", "32", "slots"),
        ("model.mtp.experts.enabled", "31", "slots"),
        ("model.mtp.bypass", "0", "boolean"),
        ("model.adapter-version", "2", "version"),
        ("delivery.comparison.1.operation.1.effective", "8", "bytes"),
        ("delivery.comparison.1.operation.1.encoded", "4", "bytes"),
    ] {
        let row = find(&items, name);
        assert_eq!(row["value"], value, "{name}");
        assert_eq!(row["unit"], unit, "{name}");
    }
    let half = |part| {
        find(&items, &format!("work.headroom.{part}"))["value"]
            .as_str()
            .unwrap()
            .parse::<u128>()
            .unwrap()
    };
    assert_eq!(
        (half("high64") << 64) | half("low64"),
        report.selected.headroom()
    );
}
