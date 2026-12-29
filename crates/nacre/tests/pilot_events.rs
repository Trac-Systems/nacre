#[path = "../src/telemetry.rs"]
mod telemetry;

use std::{fmt::Debug, fs, path::PathBuf};

#[cfg(windows)]
use nacre_host::windows::files::{Directory, Name};
#[cfg(unix)]
use std::{
    fs::{DirBuilder, File, OpenOptions},
    io::Write,
    os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
};

use nacre_codec::{Decode, Encode, Hash, decode_exact};
use telemetry::{
    Append, Clock, Costs, Error, Event, Failure, Finality, Gap, Keys, Limits, Missing, Outcome,
    Reading, Record, Resource, Role, Stage, Store, Writes, extent,
};

const OPEN: Limits = Limits {
    disk_bytes: u64::MAX,
    index_bytes: u64::MAX,
    replay_bytes: u64::MAX,
};

const HEADER: usize = 54;
const CHECKSUM: usize = 32;
const LOG: &str = "events";
const CHECKPOINT: &str = "events.checkpoint";
const STAGED: &str = "events.checkpoint.next";

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        let mut nonce = [0; 8];
        getrandom::fill(&mut nonce).unwrap();
        let name = format!(
            "events-{}-{:016x}",
            std::process::id(),
            u64::from_le_bytes(nonce)
        );
        let path = std::env::temp_dir().join(name);
        #[cfg(unix)]
        DirBuilder::new().mode(0o700).create(&path).unwrap();
        #[cfg(windows)]
        Directory::open(path.parent().unwrap())
            .unwrap()
            .create_private_child(&Name::native(path.file_name().unwrap()).unwrap())
            .unwrap();
        Self(path)
    }

    fn open(&self, limits: Limits) -> Result<Store, Error> {
        #[cfg(unix)]
        let dir = File::open(&self.0).unwrap();
        #[cfg(windows)]
        let dir = Directory::open_private(&self.0).unwrap();
        Store::open(&dir, limits)
    }

    fn bytes(&self, name: &str) -> Vec<u8> {
        fs::read(self.0.join(name)).unwrap()
    }

    fn write(&self, name: &str, bytes: &[u8]) {
        #[cfg(unix)]
        OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(self.0.join(name))
            .unwrap()
            .write_all(bytes)
            .unwrap();
        #[cfg(windows)]
        {
            // These fixtures inject the raw cross-platform file pair.
            if name == CHECKPOINT {
                match fs::remove_dir_all(self.0.join(".events-redo")) {
                    Ok(()) => {}
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                    Err(error) => panic!("remove checkpoint fixture redo: {error}"),
                }
            }
            let dir = Directory::open_private(&self.0).unwrap();
            let name = Name::text(name).unwrap();
            let file = match dir.open_mutable(&name) {
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    dir.create_file(&name)
                }
                result => result,
            }
            .unwrap();
            file.io().set_len(0).unwrap();
            file.io().write_all_at(0, bytes).unwrap();
        }
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

fn id(label: u64) -> Hash {
    let mut id = [0xff; 32];
    id[..8].copy_from_slice(&label.to_le_bytes());
    id
}

fn event(label: u64) -> Event {
    use Reading::{Measured, Unavailable};
    Event {
        record: Record {
            id: id(label),
            keys: Keys {
                run: id(1),
                controller: id(2),
                attempt: id(100 + label),
                height: Some(0x8877_6655_4433_2211),
                anchor: Some(id(3)),
                start: Some(u64::MAX),
                commitment: Some(id(4)),
                draw: Some(id(5)),
                block: Some(id(6)),
                position: Some(u64::from(u16::MAX)),
                build: Some(id(7)),
                device: Some(id(8)),
            },
            role: Role::Contributor,
            clock: Clock::from_ticks(id(9), 0x1234, 0x5678, u64::MAX).unwrap(),
            costs: Costs {
                cpu_core_ns: Measured(0),
                gpu_ns: Unavailable(Missing::NotMeasured),
                provider_calls: Measured(1),
                provider_tokens: Measured(u64::MAX),
                energy_millijoules: Unavailable(Missing::Unavailable),
                provider_charge: Measured(u128::MAX),
                charge_unit: Some(id(10)),
                chain_base_units: Measured(0),
                read_bytes: Measured(0x1234_5678_90ab_cdef),
                written_bytes: Measured(0x90ab_cdef_1234_5678),
                work_units: Unavailable(Missing::Unknown),
            },
            stage: Stage::Included,
            outcome: Outcome::Succeeded,
            finality: Finality::Provisional,
            reversal_of: None,
            missing: None,
        },
        models: Box::new([id(11), id(12), id(11)]),
    }
}

fn early(label: u64) -> Event {
    let mut value = event(label);
    let keys = &mut value.record.keys;
    keys.height = None;
    keys.anchor = None;
    keys.start = None;
    keys.commitment = None;
    keys.draw = None;
    keys.block = None;
    keys.position = None;
    keys.build = None;
    keys.device = None;
    value.record.stage = Stage::Started;
    value.record.finality = Finality::Unobserved;
    value.record.costs.provider_charge = Reading::Unavailable(Missing::Withheld);
    value.record.costs.charge_unit = None;
    value.models = Box::new([]);
    value
}

fn error<T>(result: Result<T, Error>, expected: Error) {
    match result {
        Ok(_) => panic!("expected {expected:?}, got success"),
        Err(actual) => assert_eq!(actual, expected),
    }
}

fn put(store: &mut Store, event: &Event, writes: &mut Writes) {
    assert_eq!(store.append(event.clone(), writes), Ok(Append::Recorded));
}

fn frame(version: u16, payload: &[u8]) -> Vec<u8> {
    frame_after(version, payload, None)
}

fn frame_after(version: u16, payload: &[u8], previous: Option<&[u8]>) -> Vec<u8> {
    let mut bytes = b"NEVT".to_vec();
    version.encode(&mut bytes);
    (payload.len() as u64).encode(&mut bytes);
    (!(payload.len() as u64)).encode(&mut bytes);
    bytes.extend_from_slice(
        previous.map_or(&[0; CHECKSUM], |frame| &frame[frame.len() - CHECKSUM..]),
    );
    bytes.extend_from_slice(payload);
    let mut digest = blake3::Hasher::new_derive_key("nacre local telemetry frame v1");
    digest.update(&bytes);
    bytes.extend_from_slice(digest.finalize().as_bytes());
    bytes
}

fn payload(event: &Event) -> Vec<u8> {
    let mut bytes = event.record.encode_to_vec();
    for model in event.models.iter() {
        model.encode(&mut bytes);
    }
    bytes
}

const SENTINELS: [&str; 5] = [
    "SENTINEL private salt 8D03",
    "SENTINEL private prompt 0FE8",
    "SENTINEL selected sample 598D",
    "SENTINEL private credential 965F",
    "SENTINEL unpublished audit 47B9",
];

struct Source<T> {
    projection: T,
    private: [&'static str; 5],
}

fn redacted(bytes: &[u8]) {
    for sentinel in SENTINELS {
        assert!(
            !bytes
                .windows(sentinel.len())
                .any(|window| window == sentinel.as_bytes())
        );
    }
}

fn check_projection() {
    let scratch = Scratch::new();
    let mut writes = Writes::new(u64::MAX);
    let mut store = scratch.open(OPEN).unwrap();
    let success = Source {
        projection: event(21),
        private: SENTINELS,
    };
    let failed = Source {
        projection: Failure::Timeout,
        private: SENTINELS,
    };
    assert_eq!(success.private, failed.private);

    // Every logical join key starts with zero attempts and retains each retry.
    let mut retry = early(22);
    assert_eq!(store.events(), &[]);
    assert_eq!(store.get(&success.projection.record.id), None);
    put(&mut store, &success.projection, &mut writes);
    assert_eq!(
        store.get(&success.projection.record.id),
        Some(&success.projection)
    );
    assert_eq!(store.events().len(), 1);
    let remaining = writes.remaining();
    assert_eq!(
        store.append(success.projection.clone(), &mut writes),
        Ok(Append::AlreadyRecorded),
    );
    assert_eq!(writes.remaining(), remaining);

    let mut same_join = success.projection.clone();
    same_join.record.id = id(20);
    same_join.record.keys.attempt = id(120);
    put(&mut store, &same_join, &mut writes);
    assert_eq!(
        store.events(),
        &[success.projection.clone(), same_join.clone()]
    );

    retry.record.outcome = Outcome::Failed(failed.projection);
    retry.record.missing = Some(Missing::Withheld);
    put(&mut store, &retry, &mut writes);
    let attempts: Vec<_> = store
        .events()
        .iter()
        .map(|event| event.record.keys.attempt)
        .collect();
    assert_eq!(attempts, [id(121), id(120), id(122)]);
    assert!(
        store
            .events()
            .iter()
            .all(|event| event.record.keys.run == id(1) && event.record.keys.controller == id(2))
    );

    let mut reversal = success.projection.clone();
    reversal.record.id = id(23);
    reversal.record.outcome = Outcome::Failed(Failure::Rollback);
    reversal.record.finality = Finality::Reversed;
    reversal.record.reversal_of = Some(success.projection.record.id);
    put(&mut store, &reversal, &mut writes);
    let mut pin = event(24);
    pin.record.finality = Finality::Pinned;
    pin.record.stage = Stage::Pinned;
    pin.record.outcome = Outcome::Unavailable(Missing::Unknown);
    put(&mut store, &pin, &mut writes);

    let mut conflict = success.projection.clone();
    conflict.record.costs.cpu_core_ns = Reading::Unavailable(Missing::NotMeasured);
    let failure = store.append(conflict, &mut writes);
    assert_eq!(failure, Err(Error::Conflict));
    redacted(format!("{failure:?}").as_bytes());
    let mut invalid = reversal.clone();
    invalid.record.reversal_of = Some(invalid.record.id);
    assert_eq!(store.append(invalid, &mut writes), Err(Error::Projection));
    store.checkpoint(&mut writes).unwrap();
    assert_eq!(scratch.open(OPEN).err(), Some(Error::Busy));
    drop(store);
    let reopened = scratch.open(OPEN).unwrap();
    assert_eq!(
        reopened.events(),
        &[success.projection, same_join, retry, reversal, pin]
    );
    let costs = &reopened.events()[0].record.costs;
    assert_eq!(costs.cpu_core_ns, Reading::Measured(0));
    assert_eq!(costs.gpu_ns, Reading::Unavailable(Missing::NotMeasured));
    assert_eq!(costs.provider_charge, Reading::Measured(u128::MAX));
    let chain = &reopened.events()[2].record.keys;
    assert_eq!(chain.height, None);
    assert_eq!(chain.commitment, None);
    assert_eq!(chain.block, None);
    assert_eq!(reopened.gap(), None);
    redacted(format!("{:?}", reopened.events()).as_bytes());
    drop(reopened);
    for name in [LOG, CHECKPOINT] {
        redacted(&scratch.bytes(name));
        #[cfg(unix)]
        let mode = fs::metadata(scratch.0.join(name))
            .unwrap()
            .permissions()
            .mode();
        #[cfg(unix)]
        assert_eq!(mode & 0o777, 0o600);
        #[cfg(windows)]
        Directory::open_private(&scratch.0)
            .unwrap()
            .open_read(
                &Name::text(name).unwrap(),
                nacre_host::windows::files::ReaderShare::Pinned,
            )
            .unwrap();
    }

    // Unknown wire tags remain closed even when a foreign record contains
    // private text that could otherwise appear in a decoder diagnostic.
    let foreign = Scratch::new();
    let mut raw = payload(&event(25));
    let role = 32 + event(25).record.keys.encode_to_vec().len();
    raw[role] = 0xff;
    for sentinel in SENTINELS {
        raw.extend_from_slice(sentinel.as_bytes());
    }
    foreign.write(LOG, &frame(1, &raw));
    let problem = foreign.open(OPEN).err().unwrap();
    assert_eq!(problem, Error::Projection);
    redacted(format!("{problem:?}").as_bytes());
}

fn check_restarts() {
    let scratch = Scratch::new();
    let mut writes = Writes::new(u64::MAX);
    let first = early(30);
    let second = event(31);
    let third = event(32);
    let first_frame = frame(2, &payload(&first));
    let second_frame = frame_after(2, &payload(&second), Some(&first_frame));
    let third_frame = frame_after(2, &payload(&third), Some(&second_frame));

    for (count, event) in [&first, &second, &third].into_iter().enumerate() {
        let mut store = scratch.open(OPEN).unwrap();
        assert_eq!(store.events().len(), count);
        put(&mut store, event, &mut writes);
        if count == 0 {
            store.checkpoint(&mut writes).unwrap();
        }
    }
    let complete = [&first_frame[..], &second_frame, &third_frame].concat();
    assert_eq!(scratch.bytes(LOG), complete);
    let checkpoint = scratch.bytes(CHECKPOINT);
    let mut expected_checkpoint = b"NACEVCP1".to_vec();
    expected_checkpoint.extend_from_slice(&(first_frame.len() as u64).to_le_bytes());
    let mut digest = blake3::Hasher::new_derive_key("nacre local telemetry checkpoint prefix v1");
    digest.update(&first_frame);
    expected_checkpoint.extend_from_slice(digest.finalize().as_bytes());
    let mut checksum = blake3::Hasher::new_derive_key("nacre local telemetry frame v1");
    checksum.update(&expected_checkpoint);
    expected_checkpoint.extend_from_slice(checksum.finalize().as_bytes());
    assert_eq!(checkpoint, expected_checkpoint);

    // Restart at every possible byte boundary of the final append.
    let prefix = [&first_frame[..], &second_frame].concat();
    for cut in 0..=third_frame.len() {
        let bytes = [&prefix[..], &third_frame[..cut]].concat();
        scratch.write(LOG, &bytes);
        let mut reopened = scratch.open(OPEN).unwrap();
        let gap = (cut > 0 && cut < third_frame.len()).then_some(Gap {
            offset: prefix.len() as u64,
            bytes: cut as u64,
        });
        assert_eq!(reopened.gap(), gap, "cut {cut}");
        let events = if cut == third_frame.len() {
            vec![first.clone(), second.clone(), third.clone()]
        } else {
            vec![first.clone(), second.clone()]
        };
        assert_eq!(reopened.events(), events, "cut {cut}");
        assert_eq!(scratch.bytes(LOG), bytes);
        if let Some(gap) = gap {
            assert_eq!(
                reopened.append(third.clone(), &mut writes),
                Err(Error::Gap(gap))
            );
            assert_eq!(
                reopened.repair_gap(Gap {
                    bytes: gap.bytes - 1,
                    ..gap
                }),
                Err(Error::Projection),
            );
            if cut == third_frame.len() - 1 {
                reopened.repair_gap(gap).unwrap();
                put(&mut reopened, &third, &mut writes);
                drop(reopened);
                let check = scratch.open(OPEN).unwrap();
                assert_eq!(check.gap(), None);
                assert_eq!(
                    check.events(),
                    &[first.clone(), second.clone(), third.clone()]
                );
                assert_eq!(scratch.bytes(LOG), complete);
            }
        }
    }

    // A replacement abandoned at any byte boundary leaves the old checkpoint.
    for cut in [0, 1, checkpoint.len() - 1, checkpoint.len()] {
        scratch.write(STAGED, &checkpoint[..cut]);
        let store = scratch.open(OPEN).unwrap();
        assert_eq!(store.events().len(), 3);
        assert_eq!(scratch.bytes(CHECKPOINT), checkpoint);
        assert!(!scratch.0.join(STAGED).exists());
    }
    let mut store = scratch.open(OPEN).unwrap();
    store.checkpoint(&mut writes).unwrap();
    drop(store);
    assert_ne!(scratch.bytes(CHECKPOINT), checkpoint);
    assert_eq!(scratch.open(OPEN).unwrap().events().len(), 3);
    scratch.write(LOG, &prefix);
    error(
        scratch.open(OPEN),
        Error::Corrupt {
            offset: prefix.len() as u64,
        },
    );

    scratch.write(CHECKPOINT, &checkpoint);
    let mut damaged = complete.clone();
    damaged[first_frame.len() + second_frame.len() - 1] ^= 1;
    scratch.write(LOG, &damaged);
    error(
        scratch.open(OPEN),
        Error::Corrupt {
            offset: first_frame.len() as u64,
        },
    );
    scratch.write(LOG, &[&first_frame[..], &third_frame].concat());
    error(
        scratch.open(OPEN),
        Error::Corrupt {
            offset: first_frame.len() as u64,
        },
    );
    let mut damaged = complete.clone();
    damaged[first_frame.len() - 1] ^= 1;
    scratch.write(LOG, &damaged);
    error(scratch.open(OPEN), Error::Corrupt { offset: 0 });
    let mut damaged_checkpoint = checkpoint.clone();
    damaged_checkpoint[20] ^= 1;
    scratch.write(LOG, &complete);
    scratch.write(CHECKPOINT, &damaged_checkpoint);
    error(scratch.open(OPEN), Error::Corrupt { offset: 0 });

    // A complete, checksummed replacement at a protected extent is also detected.
    let mut other = first.clone();
    other.record.keys.attempt = id(500);
    scratch.write(CHECKPOINT, &checkpoint);
    scratch.write(
        LOG,
        &[
            &frame(2, &payload(&other))[..],
            &complete[first_frame.len()..],
        ]
        .concat(),
    );
    error(
        scratch.open(OPEN),
        Error::Corrupt {
            offset: first_frame.len() as u64,
        },
    );

    let duplicate = Scratch::new();
    let repeated = frame_after(2, &payload(&first), Some(&first_frame));
    let following = frame_after(2, &payload(&second), Some(&repeated));
    duplicate.write(LOG, &[&first_frame[..], &repeated, &following].concat());
    let reopened = duplicate.open(OPEN).unwrap();
    assert_eq!(reopened.events(), &[first.clone(), second.clone()]);
    drop(reopened);
    let mut conflict = first;
    conflict.record.keys.attempt = id(501);
    duplicate.write(
        LOG,
        &[
            &first_frame[..],
            &frame_after(2, &payload(&conflict), Some(&first_frame)),
            &second_frame,
        ]
        .concat(),
    );
    error(duplicate.open(OPEN), Error::Conflict);
    let mut conflict = second;
    conflict.models[0] = id(502);
    duplicate.write(
        LOG,
        &[
            &first_frame[..],
            &second_frame,
            &frame_after(2, &payload(&conflict), Some(&second_frame)),
            &third_frame,
        ]
        .concat(),
    );
    error(duplicate.open(OPEN), Error::Conflict);
}

fn exact<T: Debug + Decode + Encode + Eq>(value: T, width: usize) {
    let encoded = value.encode_to_vec();
    assert_eq!(encoded.len(), width);
    assert!(decode_exact::<T>(&encoded[..width - 1]).is_err());
    assert_eq!(decode_exact::<T>(&encoded).unwrap(), value);
    let mut extended = encoded;
    extended.push(0xff);
    assert!(decode_exact::<T>(&extended).is_err());
}

fn check_widths_and_clocks() {
    exact([0x42; 32], 32);
    exact(u16::MAX, 2);
    exact(u64::MAX, 8);
    exact(u128::MAX, 16);

    let scratch = Scratch::new();
    let value = early(40);
    let raw = payload(&value);
    let models = [&id(44)[..], &[0u8]].concat();
    for width in [31, 32, 33] {
        let payload = [&raw[..], &models[..width]].concat();
        scratch.write(LOG, &frame(1, &payload));
        let result = scratch.open(OPEN);
        if width == 32 {
            assert_eq!(&*result.unwrap().events()[0].models, &[id(44)]);
        } else {
            error(result, Error::Projection);
        }
    }

    for version in [0, 1, 2, 3] {
        scratch.write(LOG, &frame(version, &raw));
        if matches!(version, 1 | 2) {
            assert_eq!(
                scratch.open(OPEN).unwrap().events(),
                std::slice::from_ref(&value)
            );
        } else {
            error(scratch.open(OPEN), Error::Version);
        }
    }
    let mut invalid_header = frame(1, &raw);
    invalid_header[HEADER - CHECKSUM - 1] ^= 0x80;
    scratch.write(LOG, &invalid_header);
    error(scratch.open(OPEN), Error::Corrupt { offset: 0 });
    scratch.write(LOG, &invalid_header[..HEADER]);
    error(scratch.open(OPEN), Error::Corrupt { offset: 0 });
    invalid_header[0] ^= 1;
    scratch.write(LOG, &invalid_header[..1]);
    error(scratch.open(OPEN), Error::Corrupt { offset: 0 });

    let mut overflowing_header = b"NEVT".to_vec();
    1u16.encode(&mut overflowing_header);
    u64::MAX.encode(&mut overflowing_header);
    0u64.encode(&mut overflowing_header);
    [0u8; CHECKSUM].encode(&mut overflowing_header);
    scratch.write(LOG, &overflowing_header);
    error(scratch.open(OPEN), Error::Corrupt { offset: 0 });

    for (elapsed, end) in [
        (0, Ok(u64::MAX - 1)),
        (1, Ok(u64::MAX)),
        (2, Err(Error::Clock)),
    ] {
        let scratch = Scratch::new();
        let mut event = value.clone();
        event.record.clock.started_ns = u64::MAX - 1;
        event.record.clock.elapsed_ns = elapsed;
        assert_eq!(event.record.clock.finished_ns(), end);
        let mut store = scratch.open(OPEN).unwrap();
        let mut writes = Writes::new(u64::MAX);
        match end {
            Ok(_) => {
                put(&mut store, &event, &mut writes);
                drop(store);
                assert_eq!(scratch.open(OPEN).unwrap().events(), &[event]);
            }
            Err(expected) => {
                error(store.append(event.clone(), &mut writes), expected);
                assert_eq!(writes.remaining(), u64::MAX);
                assert!(scratch.bytes(LOG).is_empty());
                drop(store);
                scratch.write(LOG, &frame(1, &payload(&event)));
                error(scratch.open(OPEN), expected);
            }
        }
    }
    for end in [0, 1, 2] {
        let result = Clock::from_ticks(id(43), 1, end, 0);
        if end == 0 {
            error(result, Error::Clock);
        } else {
            assert_eq!(result.unwrap().elapsed_ns, end - 1);
        }
    }
}

fn constrained(resource: Resource, allowance: u64) -> Limits {
    match resource {
        Resource::Disk => Limits {
            disk_bytes: allowance,
            ..OPEN
        },
        Resource::Index => Limits {
            index_bytes: allowance,
            ..OPEN
        },
        Resource::Replay => Limits {
            replay_bytes: allowance,
            ..OPEN
        },
        Resource::Write => unreachable!("write allowances are caller-owned"),
    }
}

fn measured_index(store: &Store) -> u64 {
    let (events, slots, models) = store.index_storage();
    let model_bytes = store
        .events()
        .iter()
        .map(|event| size_of_val(&*event.models) as u64)
        .sum::<u64>();
    assert_eq!(models, model_bytes);
    (events * size_of::<Event>() + slots * size_of::<Option<std::num::NonZeroUsize>>()) as u64
        + model_bytes
}

#[test]
fn live_index_counts_reserved_slots_and_models() {
    let full = Scratch::new();
    let mut store = full.open(OPEN).unwrap();
    let mut writes = Writes::new(u64::MAX);
    for count in 1..=9 {
        let mut event = early(count);
        event.models = vec![id(99); count as usize].into_boxed_slice();
        let prefix = full.bytes(LOG);
        put(&mut store, &event, &mut writes);
        let log = full.bytes(LOG);
        let measured = measured_index(&store);
        let (events, slots, _) = store.index_storage();
        println!("index n={count} event_capacity={events} lookup_slots={slots} demand={measured}");
        for limit in [measured - 1, measured, measured + 1] {
            let limited = Scratch::new();
            let limits = constrained(Resource::Index, limit);
            limited.write(LOG, &prefix);
            let mut append = limited.open(limits).unwrap();
            let result = append.append(event.clone(), &mut writes);
            if limit < measured {
                error(result, Error::Exhausted(Resource::Index));
                assert_eq!(limited.bytes(LOG), prefix);
            } else {
                assert_eq!(result, Ok(Append::Recorded));
                assert_eq!(measured_index(&append), measured);
                assert_eq!(limited.bytes(LOG), log);
            }
            drop(append);
            limited.write(LOG, &log);
            let reopened = limited.open(limits);
            if limit < measured {
                error(reopened, Error::Exhausted(Resource::Index));
            } else {
                let reopened = reopened.unwrap();
                assert_eq!(reopened.events(), store.events());
                assert_eq!(measured_index(&reopened), measured);
            }
        }
    }
}

#[test]
fn gap_repair_preserves_later_frames() {
    let dir = Scratch::new();
    let mut store = dir.open(OPEN).unwrap();
    let mut writes = Writes::new(u64::MAX);
    put(&mut store, &early(1), &mut writes);
    store.checkpoint(&mut writes).unwrap();
    let start = dir.bytes(LOG).len();
    put(&mut store, &event(2), &mut writes);
    let next = dir.bytes(LOG).len();
    put(&mut store, &early(3), &mut writes);
    drop(store);
    let original = dir.bytes(LOG);
    let later = &original[next..];
    let checkpoint = dir.bytes(CHECKPOINT);
    let payload_end = next - CHECKSUM;
    for removed in 1..=payload_end - start - HEADER {
        let mut damaged = original.clone();
        damaged.drain(start + HEADER..start + HEADER + removed);
        assert!(damaged.ends_with(later));
        dir.write(LOG, &damaged);
        assert!(
            matches!(
                dir.open(OPEN),
                Err(Error::Corrupt { .. } | Error::Projection)
            ),
            "removed {removed} bytes with an intact later frame"
        );
        assert_eq!(dir.bytes(LOG), damaged);
        assert_eq!(dir.bytes(CHECKPOINT), checkpoint);
    }

    let removed = later.len() + 1;
    let mut damaged = original.clone();
    damaged.drain(start + HEADER..start + HEADER + removed);
    dir.write(LOG, &damaged);
    let suffix = damaged.len() - start;
    let interior_demand = damaged.len() + checkpoint.len() + suffix - 1 + later.len();
    for available in [interior_demand - 1, interior_demand, interior_demand + 1] {
        error(
            dir.open(constrained(Resource::Replay, available as u64)),
            if available < interior_demand {
                Error::Exhausted(Resource::Replay)
            } else {
                Error::Corrupt {
                    offset: start as u64,
                }
            },
        );
        assert_eq!(dir.bytes(LOG), damaged);
    }

    // Exercise the extra replay reads independently on a genuine torn frame.
    let cut = &original[..next - 1];
    dir.write(LOG, cut);
    let suffix = cut.len() - start;
    let demand = cut.len() + checkpoint.len() + suffix - 1;
    for available in [demand - 1, demand, demand + 1] {
        let reopened = dir.open(constrained(Resource::Replay, available as u64));
        if available < demand {
            error(reopened, Error::Exhausted(Resource::Replay));
        } else {
            assert_eq!(
                reopened.unwrap().gap(),
                Some(Gap {
                    offset: start as u64,
                    bytes: suffix as u64
                })
            );
        }
        assert_eq!(dir.bytes(LOG), cut);
    }
    println!(
        "interior deletions={} interior replay demand={interior_demand} torn replay demand={demand}",
        payload_end - start - HEADER
    );
}

#[test]
fn gap_repair_preserves_complete_unsupported_envelopes() {
    let dir = Scratch::new();
    let mut store = dir.open(OPEN).unwrap();
    let mut writes = Writes::new(u64::MAX);
    put(&mut store, &early(1), &mut writes);
    store.checkpoint(&mut writes).unwrap();
    drop(store);
    let prefix = dir.bytes(LOG);
    let checkpoint = dir.bytes(CHECKPOINT);
    let mut event = early(2);
    event.models = vec![id(22); 400].into_boxed_slice();
    let torn = frame_after(2, &payload(&event), Some(&prefix));

    // Future payloads need not contain any fields from the current projection.
    for data in [&[][..], &payload(&early(3))] {
        let later = frame_after(3, data, Some(&torn));
        let intact = [&prefix[..], &torn, &later].concat();
        dir.write(LOG, &intact);
        error(dir.open(OPEN), Error::Version);
        assert_eq!(dir.bytes(LOG), intact);

        for at in [4093, 4094, 4095, 4096, 4097, 8186, 8187, 8188] {
            let damaged = [&prefix[..], &torn[..at], &later].concat();
            dir.write(LOG, &damaged);
            error(dir.open(OPEN), Error::Version);
            assert_eq!(dir.bytes(LOG), damaged);
            assert_eq!(dir.bytes(CHECKPOINT), checkpoint);
        }

        let at = 4095;
        let damaged = [&prefix[..], &torn[..at], &later].concat();
        dir.write(LOG, &damaged);
        let second_read = at + later.len() - 1 - (4096 - 3);
        let demand = damaged.len() + checkpoint.len() + 4096 + second_read + later.len();
        for available in [demand - 1, demand, demand + 1] {
            error(
                dir.open(constrained(Resource::Replay, available as u64)),
                if available < demand {
                    Error::Exhausted(Resource::Replay)
                } else {
                    Error::Version
                },
            );
            assert_eq!(dir.bytes(LOG), damaged);
            assert_eq!(dir.bytes(CHECKPOINT), checkpoint);
        }
        println!("unsupported payload={} replay demand={demand}", data.len());
        let mut bad = damaged;
        *bad.last_mut().unwrap() ^= 1;
        dir.write(LOG, &bad);
        assert_eq!(
            dir.open(OPEN).unwrap().gap(),
            Some(Gap {
                offset: prefix.len() as u64,
                bytes: (bad.len() - prefix.len()) as u64,
            })
        );
        assert_eq!(dir.bytes(LOG), bad);
        assert_eq!(dir.bytes(CHECKPOINT), checkpoint);
    }
}

#[test]
fn commitment_position_replays_across_frame_versions() {
    use nacre_ledger::AcceptedCommit;

    let dir = Scratch::new();
    let mut expected = Vec::new();
    let mut first = event(1);
    first.record.keys.position = Some(u64::from(u16::MAX));
    let mut legacy = first
        .record
        .clone()
        .map_position(|position| u16::try_from(position).unwrap())
        .encode_to_vec();
    for model in &first.models {
        model.encode(&mut legacy);
    }
    dir.write(LOG, &frame(1, &legacy));
    let mut store = dir.open(OPEN).unwrap();
    let mut writes = Writes::new(u64::MAX);
    assert_eq!(store.events(), std::slice::from_ref(&first));
    assert_eq!(
        store.append(first.clone(), &mut writes),
        Ok(Append::AlreadyRecorded)
    );
    expected.push(first);
    store.checkpoint(&mut writes).unwrap();
    for position in [65534, 65535, 65536, u64::MAX - 1, u64::MAX] {
        let fact = AcceptedCommit {
            height: 1,
            accepted_position: position,
            author: id(9),
            gain: 1,
            bounty: None,
        };
        let fact = decode_exact::<AcceptedCommit>(&fact.encode_to_vec()).unwrap();
        let mut row = event(position % 1000 + 2);
        row.record.keys.position = Some(fact.accepted_position);
        put(&mut store, &row, &mut writes);
        expected.push(row);
    }
    drop(store);
    let restored = dir.open(OPEN).unwrap();
    assert_eq!(restored.events(), expected);
}

fn check_limits() {
    let probe = Scratch::new();
    let mut store = probe.open(OPEN).unwrap();
    let mut writes = Writes::new(u64::MAX);
    let events = [early(50), early(51), early(52)];
    for event in &events {
        put(&mut store, event, &mut writes);
    }
    let log = probe.bytes(LOG);
    let log_bytes = log.len() as u64;
    assert_eq!(u64::MAX - writes.remaining(), log_bytes);
    store.checkpoint(&mut writes).unwrap();
    drop(store);
    let checkpoint = probe.bytes(CHECKPOINT);
    let disk_bytes = log_bytes + checkpoint.len() as u64;
    assert_eq!(u64::MAX - writes.remaining(), disk_bytes);

    let index_bytes = measured_index(&probe.open(OPEN).unwrap());
    for (resource, demand) in [
        (Resource::Disk, disk_bytes),
        (Resource::Index, index_bytes),
        (Resource::Replay, disk_bytes),
    ] {
        for available in [demand - 1, demand, demand + 1] {
            let result = probe.open(constrained(resource, available));
            if available < demand {
                error(result, Error::Exhausted(resource));
            } else {
                assert_eq!(result.unwrap().events(), events);
            }
            assert_eq!(probe.bytes(LOG), log);
            assert_eq!(probe.bytes(CHECKPOINT), checkpoint);
        }
    }

    for (resource, demand) in [
        (Resource::Write, log_bytes),
        (Resource::Disk, log_bytes),
        (Resource::Index, index_bytes),
    ] {
        for available in [demand - 1, demand, demand + 1] {
            let scratch = Scratch::new();
            let limits = if resource == Resource::Write {
                OPEN
            } else {
                constrained(resource, available)
            };
            let mut store = scratch.open(limits).unwrap();
            let mut writes = Writes::new(if resource == Resource::Write {
                available
            } else {
                u64::MAX
            });
            for event in &events[..2] {
                put(&mut store, event, &mut writes);
            }
            let before = scratch.bytes(LOG);
            let remaining = writes.remaining();
            let result = store.append(events[2].clone(), &mut writes);
            if available < demand {
                error(result, Error::Exhausted(resource));
                assert_eq!(writes.remaining(), remaining);
                assert_eq!(scratch.bytes(LOG), before);
                assert_eq!(store.events(), &events[..2]);
                drop(store);
                store = scratch.open(OPEN).unwrap();
                writes = Writes::new(log_bytes);
                put(&mut store, &events[2], &mut writes);
            } else {
                assert_eq!(result, Ok(Append::Recorded));
            }
            assert_eq!(store.events(), events);
            assert_eq!(scratch.bytes(LOG), log);
        }
    }

    // A replacement temporarily retains both checkpoints. Preflight the
    // staging bytes and confirm that no allowance is consumed on refusal.
    let tail = event(53);
    let tail_bytes = frame(1, &payload(&tail)).len() as u64;
    let peak = disk_bytes + tail_bytes + checkpoint.len() as u64;
    for (resource, demand) in [
        (Resource::Disk, peak),
        (Resource::Write, checkpoint.len() as u64),
    ] {
        for available in [demand - 1, demand, demand + 1] {
            let scratch = Scratch::new();
            scratch.write(LOG, &log);
            scratch.write(CHECKPOINT, &checkpoint);
            let limits = if resource == Resource::Disk {
                constrained(resource, available)
            } else {
                OPEN
            };
            let mut store = scratch.open(limits).unwrap();
            put(&mut store, &tail, &mut Writes::new(tail_bytes));
            let mut writes = Writes::new(if resource == Resource::Write {
                available
            } else {
                u64::MAX
            });
            let before = writes.remaining();
            let result = store.checkpoint(&mut writes);
            if available < demand {
                error(result, Error::Exhausted(resource));
                assert_eq!(writes.remaining(), before);
                assert_eq!(scratch.bytes(CHECKPOINT), checkpoint);
            } else {
                result.unwrap();
                assert_eq!(writes.remaining(), before - checkpoint.len() as u64);
                assert_ne!(scratch.bytes(CHECKPOINT), checkpoint);
                store.checkpoint(&mut Writes::new(0)).unwrap();
            }
            assert!(!scratch.0.join(STAGED).exists());
        }
    }

    // Keep write allowance cumulative across reopen and across event and
    // checkpoint writes. Unused allowance survives a failed I/O attempt.
    let scratch = Scratch::new();
    let mut writes = Writes::new(disk_bytes);
    let mut store = scratch.open(OPEN).unwrap();
    for event in &events[..2] {
        put(&mut store, event, &mut writes);
    }
    drop(store);
    let mut store = scratch.open(OPEN).unwrap();
    put(&mut store, &events[2], &mut writes);
    scratch.write(STAGED, b"stale");
    let available = writes.remaining();
    error(
        store.checkpoint(&mut writes),
        Error::Io(std::io::ErrorKind::AlreadyExists),
    );
    assert_eq!(writes.remaining(), available);
    error(store.checkpoint(&mut writes), Error::ReopenRequired);
    drop(store);
    let mut store = scratch.open(OPEN).unwrap();
    store.checkpoint(&mut writes).unwrap();
    assert_eq!(writes.remaining(), 0);

    let mut larger = event(54);
    larger.models = (0..513).map(id).collect();
    assert_eq!(store.events(), events);
    error(
        store.append(larger.clone(), &mut writes),
        Error::Exhausted(Resource::Write),
    );
    let larger_bytes = frame(1, &payload(&larger)).len() as u64;
    put(&mut store, &larger, &mut Writes::new(larger_bytes));
    drop(store);
    error(
        probe.open(constrained(Resource::Disk, 0)),
        Error::Exhausted(Resource::Disk),
    );
    error(
        scratch.open(constrained(Resource::Replay, disk_bytes)),
        Error::Exhausted(Resource::Replay),
    );
    let store = scratch
        .open(constrained(Resource::Replay, disk_bytes + larger_bytes))
        .unwrap();
    assert_eq!(store.get(&larger.record.id), Some(&larger));

    assert_eq!(extent(0, 32, 0), Ok(0));
    assert_eq!(extent(1, 32, 0), Ok(32));
    let count = u64::MAX / 32;
    assert_eq!(extent(count - 1, 32, 31), Ok(u64::MAX - 32));
    assert_eq!(extent(count, 32, 31), Ok(u64::MAX));
    assert_eq!(extent(count + 1, 32, 31), Err(Error::Overflow));
    assert_eq!(extent(1, u64::MAX - 1, 1), Ok(u64::MAX));
    assert_eq!(extent(1, u64::MAX, 1), Err(Error::Overflow));
}

#[test]
fn pilot_funnel_redacted_events() {
    check_projection();
    check_restarts();
    check_widths_and_clocks();
    check_limits();
}

#[test]
fn acknowledged_events_survive_process_exit() {
    const CHILD: &str = "NACRE_TEST_EVENT_PROCESS_EXIT_ROOT";
    if let Some(path) = std::env::var_os(CHILD) {
        let path = PathBuf::from(path);
        #[cfg(unix)]
        let dir = File::open(path).unwrap();
        #[cfg(windows)]
        let dir = Directory::open_private(&path).unwrap();
        let mut store = Store::open(&dir, OPEN).unwrap();
        let mut writes = Writes::new(u64::MAX);
        put(&mut store, &event(71), &mut writes);
        store.checkpoint(&mut writes).unwrap();
        put(&mut store, &event(72), &mut writes);
        std::process::exit(0);
    }

    let scratch = Scratch::new();
    let result = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "acknowledged_events_survive_process_exit"])
        .env(CHILD, &scratch.0)
        .output()
        .unwrap();
    assert!(result.status.success(), "{result:?}");
    let reopened = scratch.open(OPEN).unwrap();
    assert_eq!(reopened.events(), &[event(71), event(72)]);
    assert_eq!(reopened.gap(), None);
}

#[test]
fn busy_event_file_can_be_reopened() {
    let scratch = Scratch::new();
    drop(scratch.open(OPEN).unwrap());
    #[cfg(unix)]
    let held = {
        let held = OpenOptions::new()
            .read(true)
            .write(true)
            .open(scratch.0.join(LOG))
            .unwrap();
        held.try_lock().unwrap();
        held
    };
    #[cfg(windows)]
    let held = {
        use std::{fs::OpenOptions, os::windows::fs::OpenOptionsExt};

        const FILE_SHARE_READ: u32 = 1;
        // Allow other readers and hold off a writable log open.
        OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ)
            .open(scratch.0.join(LOG))
            .unwrap()
    };
    error(scratch.open(OPEN), Error::Busy);
    drop(held);

    let mut store = scratch.open(OPEN).unwrap();
    put(&mut store, &event(73), &mut Writes::new(u64::MAX));
    drop(store);
    assert_eq!(scratch.open(OPEN).unwrap().events(), &[event(73)]);
}

#[test]
fn replacing_a_live_checkpoint_is_detected() {
    let scratch = Scratch::new();
    let mut store = scratch.open(OPEN).unwrap();
    let mut writes = Writes::new(u64::MAX);
    put(&mut store, &event(74), &mut writes);
    store.checkpoint(&mut writes).unwrap();
    let bytes = scratch.bytes(CHECKPOINT);
    let extent = scratch.bytes(LOG).len() as u64;
    scratch.write("replacement", &bytes);
    fs::remove_file(scratch.0.join(CHECKPOINT)).unwrap();
    fs::rename(scratch.0.join("replacement"), scratch.0.join(CHECKPOINT)).unwrap();
    assert_eq!(
        store.append(event(75), &mut writes),
        Err(Error::Corrupt { offset: extent })
    );
    assert_eq!(scratch.bytes(CHECKPOINT), bytes);
    assert_eq!(scratch.bytes(LOG).len() as u64, extent);
}
