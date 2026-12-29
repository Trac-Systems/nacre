use super::{release::reads, *};

use crate::local::compute::Backend;

fn metric<'a>(page: &'a serde_json::Value, name: &str) -> &'a serde_json::Value {
    page["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["name"] == name)
        .unwrap_or_else(|| panic!("missing {name}: {page}"))
}

#[tokio::test]
async fn measured_backend() {
    let reads = reads(
        1,
        &[
            "compute/benchmark",
            "compute/scorer-backends",
            "jobs/page",
            "jobs/status",
            "node/stop",
        ],
    )
    .await;
    let available = reads.data("compute/scorer-backends", json!({})).await;
    assert!(
        available["items"]
            .as_array()
            .unwrap()
            .contains(&json!("cpu"))
    );
    for backend in [Backend::Metal, Backend::Cuda] {
        assert_eq!(
            available["items"]
                .as_array()
                .unwrap()
                .contains(&json!(backend.label())),
            backend.available() == Some(true)
        );
    }

    let worker = Models::start_worker(&reads.admission).unwrap();
    let run = async |backend: Backend| {
        let reply = reads
            .data(
                "compute/benchmark",
                json!({
                    "source": {"head":true}, "backend": backend.label()
                }),
            )
            .await;
        let id = &reply["job_id"];
        loop {
            let status = reads.data("jobs/status", json!({"job_id":id})).await;
            match status["state"].as_str().unwrap() {
                "complete" => break,
                "queued" | "running" => tokio::time::sleep(Duration::from_millis(20)).await,
                _ => panic!(
                    "{backend_label} benchmark: {status}",
                    backend_label = backend.label()
                ),
            }
        }
        reads.data("jobs/page", json!({"job_id":id})).await
    };

    let cpu = run(Backend::Cpu).await;
    assert_eq!(metric(&cpu, "cpu.cpu-parity")["value"], "1");
    assert_eq!(
        metric(&cpu, "cpu.throughput")["unit"],
        "scored-tokens-per-second"
    );
    let missing = if cfg!(target_os = "macos") {
        Backend::Cuda
    } else {
        Backend::Metal
    };
    let page = run(missing).await;
    assert_eq!(
        metric(&page, &format!("{}.missing", missing.label()))["value"],
        "1"
    );
    assert_eq!(
        metric(&page, &format!("{}.throughput.unmeasured", missing.label()))["value"],
        "1"
    );
    for device in [Backend::Metal, Backend::Cuda] {
        if device.available() == Some(true) {
            let page = run(device).await;
            if let Some(parity) = page["items"]
                .as_array()
                .unwrap()
                .iter()
                .find(|row| row["name"] == format!("{}.cpu-parity", device.label()))
            {
                assert_eq!(parity["value"], "1");
                println!(
                    "{} matched the CPU loss and saturation counts",
                    device.label()
                );
            } else {
                assert_eq!(
                    metric(&page, &format!("{}.unavailable", device.label()))["value"],
                    "1"
                );
                println!(
                    "{} was detected but could not benchmark this model",
                    device.label()
                );
            }
        }
    }
    reads.data("node/stop", json!({})).await;
    worker.await.unwrap();
}

/// Local operations-matrix child. Its private stdin drives the clock and
/// supplies a deterministic slow sample while all reads and jobs go through
/// the same Node, listener and worker as a foreground daemon.
#[cfg(unix)]
pub(in crate::local) fn serve_measurements(root: &Path) {
    use std::io::{self, BufRead};

    use crate::local::{
        compute::{Measurement, Scope},
        fixture_daemon::event,
        telemetry::FIXTURE_NEXT_WORK_KEY,
    };

    let path = root.join("data");
    let config = Root::test_approved(&root.join("account/.nacre"));
    let launcher = Launcher::from_config(&config, &path).unwrap();
    let options = Options::from_fields(&object([])).unwrap();
    let (node, lock) = open(&launcher, &options, &Headroom(u128::MAX)).unwrap();
    let genesis = node.checked_head().unwrap();
    assert_eq!(genesis.height, 0);
    let net = Net::new(genesis.network, genesis.fork).unwrap();
    let data = launcher.root(RootKind::Data).unwrap();
    let auth = Auth::start_locked(data, config, net, lock).unwrap();
    let stop = node.6.subscribe();
    let admission = Arc::new(Admission::new(
        auth,
        Journal::open(data).unwrap(),
        node,
        Hosting::Standalone,
    ));

    runtime().unwrap().block_on(async {
        let listeners = Listeners::bind(0, data, &path, &path).await.unwrap();
        let limit = listeners.connection_limit(None).unwrap();
        let worker = Models::start_worker(&admission).unwrap();
        let controls = Arc::clone(&admission);
        let input = std::thread::spawn(move || {
            for command in io::stdin().lock().lines() {
                let command = command.unwrap();
                controls
                    .update(|_, node| match command.as_str() {
                        "slow-sample" => {
                            let pin = node.0.read(Select::Head).unwrap();
                            node.11.benchmarks[Backend::Cpu.index()] = Some((
                                Scope::for_pin(&pin),
                                Measurement::Compared {
                                    parity: true,
                                    elapsed: Duration::from_secs(2),
                                },
                            ));
                            assert_eq!(
                                nacre_rules::verify_work_bytes(
                                    &genesis.block_id,
                                    b"fixture proof",
                                    1 << 63
                                ),
                                Err(nacre_codec::Error::InvalidValue("block puzzle"))
                            );
                        }
                        "rotate" => {
                            let model = node.0.read(Select::Head).unwrap().release().point.model;
                            node.0
                                .stage_fixture_payment(genesis.block_id, [0x73; 32])
                                .unwrap();
                            node.0.follow([]).unwrap();
                            let pin = node.0.read(Select::Head).unwrap();
                            assert_eq!(pin.at().height, 1);
                            assert_eq!(pin.release().point.model, model);
                            FIXTURE_NEXT_WORK_KEY.set(pin.at()).unwrap();
                        }
                        "check-proof" => {
                            let pin = node.0.read(Select::Head).unwrap();
                            let key = pin.at().block_id;
                            nacre_rules::verify_work_bytes(&key, b"fixture proof", 1).unwrap();
                        }
                        _ => panic!("unknown measurement fixture command"),
                    })
                    .unwrap();
                event(command);
            }
        });
        event(listeners.tcp_addr());
        listeners.serve_host(limit, admission, stop).await.unwrap();
        worker.await.unwrap();
        input.join().unwrap();
    });
}
