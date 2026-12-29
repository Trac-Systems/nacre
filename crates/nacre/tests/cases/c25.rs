use nacre_codec::Decode;
use nacre_order::BlockHeader;
use nacre_replay::Stage;
use nacre_rules::{WorkVmState, verify_work_bytes, work_vm_sample};
use serde_json::Value;

use super::{Case, Key};
use super::{Outcome, clients::Fixture, fixture::traces};

pub(super) const CASES: &[Case] = &[Case {
    name: "work_telemetry",
    covers: &[Key::Fixture(
        "keyed RandomX preparation and measured throughput",
    )],
    run: work_telemetry,
}];

fn work_telemetry(_: &mut Fixture<'_>, _: &Value) -> Outcome {
    let traces = traces();
    let block = traces.block(Stage::MainOne, 1).unwrap();
    let key = block.parent;
    let header = traces
        .get(Stage::MainOne, "BlockHeader", &block.id)
        .unwrap();
    let difficulty = BlockHeader::decode_exact(header.wire()).unwrap().work;
    let previous = work_vm_sample(&key).and_then(|sample| sample.timing);
    let before = std::time::SystemTime::now();
    verify_work_bytes(&key, header.wire(), difficulty).unwrap();

    let sample = work_vm_sample(&key).unwrap();
    assert_eq!(sample.state, WorkVmState::Ready);
    assert!(sample.sampled_at >= before);
    assert!(sample.preparation.is_some());
    let timing = sample.timing.unwrap();
    assert_eq!(
        timing.attempts,
        previous.map_or(0, |timing| timing.attempts) + 1
    );
    assert_eq!(
        timing.hashes,
        previous.map_or(0, |timing| timing.hashes) + 1
    );
    assert!(!timing.elapsed.is_zero());
    let mut other_key = key;
    other_key[0] ^= 1;
    assert!(work_vm_sample(&other_key).is_none());
    Outcome::Passed
}
