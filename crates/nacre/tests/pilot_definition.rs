#[path = "support/pilot_definition.rs"]
mod fixture;
#[path = "../src/genesis.rs"]
mod genesis;
#[path = "fixtures/text_catalog.rs"]
mod text_catalog;

use std::{
    cell::Cell,
    fs,
    io::{self, Read},
    num::NonZeroUsize,
    path::{Path, PathBuf},
};

use fixture::{
    ACTIVE_TABLE, FILES, FULL_TABLE, Fixture, HISTORICAL_TABLE, NETWORK, POOL, REVISION, REWARD,
    SPEC, TIME, TINY_TABLE, definition, files, hex, hex_id, id,
};
use genesis::{Bytes, Checked, Definition, Document, Error, Pins, Rate};
use nacre_codec::{AccountId, AddressError, Decode, Encode, Hash, HashContext, Network, h};
use nacre_host::{Budget, Capacity};
use nacre_model::{Config, Profile, Weights};
use nacre_order::Rejection;
use nacre_rules::{Genesis, ParameterTable, TokenizerBundle};
use nacre_scorer::{Mode, Scorer};
use nacre_store::CHUNK_BYTES;

const OLD_TABLE: &str = include_str!("../../../spec/parameters-v1.hex");
const OLD_GENESIS: &str = "7a8d65545f0ab476f793746c712e375c0fad656fc224aa4b73f0142d4f4f09bd";
const SLACK: Bytes = Bytes {
    input: u64::MAX,
    scratch: u64::MAX,
    output: u64::MAX,
};

fn host(bytes: u64) -> Budget {
    Budget::new(move || {
        Ok(Capacity {
            parallelism: NonZeroUsize::MIN,
            available_bytes: bytes,
            byte_limit: bytes,
        })
    })
}

struct Metered<'a> {
    data: &'a [u8],
    reached: &'a Cell<u64>,
}

impl Read for Metered<'_> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let read = self.data.read(out)?;
        self.reached.set(self.reached.get() + read as u64);
        Ok(read)
    }
}

impl Fixture {
    fn open<'a>(&'a self, name: &str, reached: &'a Cell<u64>) -> io::Result<(u64, Metered<'a>)> {
        let data = self.raw.get(name).ok_or(io::ErrorKind::NotFound)?;
        Ok((data.len() as u64, Metered { data, reached }))
    }

    fn run(
        &self,
        definition: &Definition<'_>,
        pins: &Pins<'_>,
        tokenizer: &Path,
    ) -> Result<Checked, Error> {
        let reached = Cell::new(0);
        genesis::verify(
            definition,
            Some(pins),
            |name| self.open(name, &reached),
            tokenizer,
            SLACK,
            &host(u64::MAX),
        )
    }
}

fn assert_checked(checked: &Checked, expected: &Pins<'_>) {
    let b = &checked.bundle;
    assert_eq!(b.genesis.hash(), expected.genesis.id);
    assert_eq!(b.state.ledger, nacre_ledger::Ledger::new().root());
    assert_eq!(
        (b.state.supply, b.state.epoch_supply, b.state.tail),
        (0, 0, false)
    );
    assert_eq!((b.state.base_rate, b.initial_target), (1, 17_180));
    assert!(b.upgrade.proposals().is_empty());
    assert_eq!(b.upgrade.active, b.rules.hash());
    assert_eq!(checked.history.fork_at(0), 0);
    assert_eq!(checked.history.height(), 0);
    assert_eq!(checked.history.chainwork(), 0);
    assert_eq!(checked.history.id_at(0), Some(b.genesis.hash()));
    assert_eq!(checked.history.next_work_key().unwrap(), b.genesis.hash());
    assert_eq!(
        checked.history.next_work().unwrap() as u128,
        checked.parameters.value(6, "InitialWork").unwrap()
    );
    assert!(checked.history.block(1).is_none());
    let stats = b.zero_model.stats();
    let config = b.zero_model.config();
    assert!(
        config
            .layers
            .iter()
            .chain([&config.mtp])
            .all(|layer| !layer.bypass)
    );
    let zero = vec![0; CHUNK_BYTES];
    for (&digest, &elements) in b.zero_model.fields() {
        assert_eq!(digest, h(HashContext::Chunk, &zero[..elements * 4]));
    }
    match expected.profile {
        Profile::NacreTiny => assert_eq!(
            (
                stats.parameters,
                stats.tensors,
                stats.chunk_references,
                stats.encoded_bytes
            ),
            (5_020_566, 281, 355, 24_202)
        ),
        Profile::Nacre => {
            assert_eq!(
                (
                    stats.parameters,
                    stats.tensors,
                    stats.chunk_references,
                    stats.encoded_bytes
                ),
                (549_913_472, 1810, 8666, 366_742)
            );
            assert_eq!(config.parameter_counts().unwrap().active, 197_898_336);
            assert_eq!(4 * stats.parameters, 2_199_653_888);
        }
    }
}

fn assert_refusal(result: Result<Checked, Error>, reason: &str) {
    match result {
        Err(error) => assert!(
            error.to_string().contains(reason),
            "expected {reason}, got {error}"
        ),
        Ok(_) => panic!("expected refusal at {reason}"),
    }
}

fn network_selectors(tiny: &Fixture, tokenizer: &Path) {
    let documents = files();
    // An earlier definition stays on private IDs, network 1 included.
    for network in [0, 1, 2, 3, 4, 5, u32::MAX - 1, u32::MAX] {
        let reference = tiny.reference(network, TIME);
        let mut pins = reference.pins(tiny.profile);
        pins.network = network;
        let mut definition = definition(tiny.profile, &documents);
        definition.network = network;
        let checked = tiny.run(&definition, &pins, tokenizer);
        if network < 4 {
            assert_refusal(checked, "private network ID");
            continue;
        }
        let checked = checked.unwrap();
        assert_eq!(checked.bundle.genesis.network.id(), network);
        let account = AccountId([9; 32]);
        let domain = checked.bundle.genesis.network;
        let address = account.to_address(domain).unwrap();
        assert!(address.starts_with("pnacre1"));
        assert_eq!(AccountId::from_address(&address, domain), Ok(account));
        let wrong = account.to_address(Network::Devnet).unwrap();
        assert_eq!(
            AccountId::from_address(&wrong, domain),
            Err(AddressError::WrongHrp)
        );
    }
    assert!(u32::try_from(u64::from(u32::MAX) + 1).is_err());
    let r = tiny.reference(NETWORK, TIME);
    for size in [273, 274, 275] {
        let mut bytes = r.genesis.clone();
        bytes.resize(size, 0);
        let mut pins = r.pins(tiny.profile);
        pins.genesis.bytes = &bytes;
        let result = tiny.run(&definition(tiny.profile, &documents), &pins, tokenizer);
        assert_eq!(result.is_ok(), size == 274);
        assert_eq!(Genesis::decode_exact(&bytes).is_ok(), size == 274);
    }
    for fork in [0u32, 1, u32::MAX] {
        let mut bytes = r.genesis.clone();
        bytes[6..10].copy_from_slice(&fork.to_le_bytes());
        let mut pins = r.pins(tiny.profile);
        pins.genesis.bytes = &bytes;
        let result = tiny.run(&definition(tiny.profile, &documents), &pins, tokenizer);
        assert_eq!(result.is_ok(), fork == 0);
        assert_eq!(Genesis::decode_exact(&bytes).is_ok(), fork == 0);
    }
}

fn source_selectors(tiny: &mut Fixture, tokenizer: &Path) {
    let mut documents = files().to_vec();
    let r = tiny.reference(NETWORK, TIME);
    let pins = r.pins(tiny.profile);
    for count in [15, 16, 17] {
        documents.resize(count, files()[15]);
        let result = tiny.run(&definition(tiny.profile, &documents), &pins, tokenizer);
        assert_eq!(result.is_ok(), count == 16);
    }
    documents.truncate(16);
    let original = documents[3];
    for changed in [
        Document {
            revision: [81; 32],
            ..original
        },
        Document {
            name: FILES[4],
            ..original
        },
        Document {
            version: 4,
            ..original
        },
    ] {
        documents[3] = changed;
        assert_refusal(
            tiny.run(&definition(tiny.profile, &documents), &pins, tokenizer),
            FILES[3],
        );
    }
    documents[3] = original;
    let mut request = definition(tiny.profile, &documents);
    request.spec_revision = [0; 32];
    assert_refusal(tiny.run(&request, &pins, tokenizer), "spec source revision");
    request.spec_revision = REVISION;
    request.spec_name = "other.md";
    assert_refusal(tiny.run(&request, &pins, tokenizer), "spec file selector");
    request.spec_name = SPEC;

    let original_spec = tiny.raw[SPEC].clone();
    let original_file = tiny.raw[FILES[1]].clone();
    tiny.raw.get_mut(SPEC).unwrap()[2] ^= 1;
    assert_refusal(tiny.run(&request, &pins, tokenizer), "report-bearing spec");
    tiny.raw.insert(SPEC, original_spec.clone());
    let mut report_edit = original_spec.clone();
    let report_rows = report_edit
        .windows(4)
        .position(|bytes| bytes == b"1544")
        .unwrap();
    report_edit[report_rows + 3] = b'3';
    tiny.raw.insert(SPEC, report_edit);
    assert_refusal(tiny.run(&request, &pins, tokenizer), "report-bearing spec");
    let repinned = tiny.reference(NETWORK, TIME);
    assert_refusal(
        tiny.run(&request, &repinned.pins(tiny.profile), tokenizer),
        "embedded exam catalog report",
    );
    tiny.raw.insert(SPEC, original_spec.clone());
    tiny.raw.get_mut(SPEC).unwrap().pop();
    assert_refusal(tiny.run(&request, &pins, tokenizer), "report-bearing spec");
    tiny.raw.insert(SPEC, original_spec.clone());

    tiny.raw.get_mut(FILES[1]).unwrap().pop();
    assert_refusal(tiny.run(&request, &pins, tokenizer), FILES[1]);
    tiny.raw.insert(FILES[1], original_file.clone());
    let spec = &original_spec[..original_spec.iter().position(|&b| b == b'\n').unwrap()];
    tiny.raw.insert(SPEC, spec.to_vec());
    let repinned = tiny.reference(NETWORK, TIME);
    assert_refusal(
        tiny.run(&request, &repinned.pins(tiny.profile), tokenizer),
        "embedded exam catalog report",
    );
    tiny.raw.insert(SPEC, original_spec.clone());

    for length in [0usize, 1, 2, 1_048_575, 1_048_576, 1_048_577] {
        tiny.raw.insert(FILES[1], vec![b'x'; length]);
        let adjusted = tiny.reference(NETWORK, TIME);
        let result = tiny.run(&request, &adjusted.pins(tiny.profile), tokenizer);
        assert_eq!(
            result.is_ok(),
            (1..=1_048_576).contains(&length),
            "{length}: {:?}",
            result.err()
        );
    }
    tiny.raw.insert(FILES[1], original_file);
    for length in [0usize, 1, 2, 1_048_575, 1_048_576, 1_048_577] {
        let mut spec = vec![b'x'; length.saturating_sub(original_spec.len())];
        spec.extend(original_spec.iter().copied().take(length));
        tiny.raw.insert(SPEC, spec);
        let adjusted = tiny.reference(NETWORK, TIME);
        let result = tiny.run(&request, &adjusted.pins(tiny.profile), tokenizer);
        // A 1- or 2-byte spec passes length admission but lacks a report.
        if length == 1 || length == 2 {
            assert_refusal(result, "embedded exam catalog report");
        } else {
            assert_eq!(result.is_ok(), (1..=1_048_576).contains(&length));
        }
    }
    tiny.raw.insert(SPEC, original_spec);
}

fn pinned_records(tiny: &mut Fixture, launch: &Fixture, tokenizer: &Path) {
    let docs = files();
    let mut definition = definition(tiny.profile, &docs);
    let r = tiny.reference(NETWORK, TIME);
    let pins = r.pins(tiny.profile);
    assert_refusal(
        genesis::verify::<&[u8]>(
            &definition,
            None,
            |_| panic!("unapproved read"),
            tokenizer,
            SLACK,
            &host(0),
        ),
        "operator definition pins",
    );

    definition.time_ms += 1;
    assert_refusal(
        tiny.run(&definition, &pins, tokenizer),
        "network, time or profile",
    );
    definition.time_ms = TIME;
    definition.profile = Profile::Nacre;
    assert_refusal(
        tiny.run(&definition, &pins, tokenizer),
        "network, time or profile",
    );
    definition.profile = tiny.profile;

    let mut wrong = r.pins(tiny.profile);
    wrong.genesis.id = id(OLD_GENESIS);
    assert_refusal(tiny.run(&definition, &wrong, tokenizer), "Genesis");
    let mut wrong = r.pins(tiny.profile);
    wrong.manifest.bytes = &launch.manifest;
    assert_refusal(tiny.run(&definition, &wrong, tokenizer), "Manifest");
    for (field, offset) in [("RuleSet", 2), ("State", 34), ("UpgradeState", 2)] {
        let mut wrong = r.pins(tiny.profile);
        let expected = match field {
            "RuleSet" => &mut wrong.rules,
            "State" => &mut wrong.state,
            _ => &mut wrong.upgrade,
        };
        let mut raw = expected.bytes.to_vec();
        raw[offset] ^= 1;
        expected.bytes = &raw;
        assert_refusal(tiny.run(&definition, &wrong, tokenizer), field);
    }

    for (name, index, error) in [
        ("pool.nbe", POOL.len() - 1, "Pool suites commitment"),
        ("pool.nbe", 3, "Pool tokenizer or policy"),
        ("suites.nbe", 0, "expected format version 2, found 3"),
        (
            "reward-table.nbe",
            REWARD.len() - 1,
            "immutable reward table",
        ),
        ("coefficients.nbe", 2, "scorer table preimage"),
    ] {
        tiny.raw.get_mut(name).unwrap()[index] ^= 1;
        assert_refusal(tiny.run(&definition, &pins, tokenizer), error);
        tiny.raw.get_mut(name).unwrap()[index] ^= 1;
    }
    let old = tiny
        .raw
        .insert("scorer.nbe", launch.raw["scorer.nbe"].clone())
        .unwrap();
    assert_refusal(tiny.run(&definition, &pins, tokenizer), "Scorer profile");
    tiny.raw.insert("scorer.nbe", old);

    let old = tiny.raw.insert("parameters.nbe", hex(OLD_TABLE)).unwrap();
    assert_refusal(tiny.run(&definition, &pins, tokenizer), "parameters.nbe");
    tiny.raw.insert("parameters.nbe", old);
    let mut changed = TINY_TABLE.to_vec();
    let stamp = changed
        .windows(9)
        .position(|bytes| bytes == b"StampBits")
        .unwrap();
    changed[stamp + 9] = 9;
    tiny.raw.insert("parameters.nbe", changed);
    assert_refusal(
        tiny.run(&definition, &pins, tokenizer),
        "ParameterTable values",
    );
    tiny.raw.insert("parameters.nbe", TINY_TABLE.to_vec());

    for bytes in [12_083, 12_084, 12_085] {
        let mut raw = TINY_TABLE.to_vec();
        raw.resize(bytes, 0);
        tiny.raw.insert("parameters.nbe", raw);
        assert_eq!(
            tiny.run(&definition, &pins, tokenizer).is_ok(),
            bytes == 12_084
        );
    }
    // The row count is the two-byte VarU64 `b0 01`. Each tested count has its
    // high bit set, so replacing the first byte keeps the continuation byte.
    assert_eq!(TINY_TABLE[2..4], [0xb0, 0x01]);
    for count in [175, 176, 177] {
        let mut raw = TINY_TABLE.to_vec();
        raw[2] = count;
        tiny.raw.insert("parameters.nbe", raw);
        let result = tiny.run(&definition, &pins, tokenizer);
        if count == 176 {
            result.unwrap();
        } else {
            assert_refusal(result, "ParameterTable rows");
        }
    }
    tiny.raw.insert("parameters.nbe", TINY_TABLE.to_vec());
    let tokenizer_wire = tiny.raw["tokenizer.nbe"].clone();
    for size in [122, 123, 124] {
        let mut raw = tokenizer_wire.clone();
        raw.resize(size, 0);
        tiny.raw.insert("tokenizer.nbe", raw);
        assert_eq!(tiny.run(&definition, &pins, tokenizer).is_ok(), size == 123);
    }
    tiny.raw.insert("tokenizer.nbe", tokenizer_wire);

    definition.splits = None;
    assert_refusal(
        tiny.run(&definition, &pins, tokenizer),
        "explicit split selection",
    );
    let mut split_wire = vec![1, 0];
    split_wire.extend(NETWORK.to_le_bytes());
    split_wire.extend([0; 4]);
    split_wire.extend(1u64.to_le_bytes());
    split_wire.extend([1; 32]);
    split_wire.extend([0; 4]);
    let splits = [Rejection {
        activation: 1,
        parent: pins.genesis.id,
        proposal: [1; 32],
        artifact: None,
        digest: h(HashContext::ForkId, &split_wire),
    }];
    definition.splits = Some(&splits);
    assert_refusal(
        tiny.run(&definition, &pins, tokenizer),
        "explicit split selection",
    );
    let mut selected = r.pins(tiny.profile);
    selected.splits = &splits;
    let checked = tiny.run(&definition, &selected, tokenizer).unwrap();
    assert_eq!(checked.history.fork_at(0), 0);
    assert_eq!(checked.history.rejection_at(1), splits.first());
    assert_eq!(
        checked.history.fork_at(1),
        u32::from_le_bytes(splits[0].digest[..4].try_into().unwrap())
    );
    let mut wrong_digest = splits.clone();
    wrong_digest[0].digest[31] ^= 1;
    definition.splits = Some(&wrong_digest);
    selected.splits = &wrong_digest;
    assert_refusal(tiny.run(&definition, &selected, tokenizer), "split digest");
}

fn parameter_ranges(tiny: &Fixture, launch: &Fixture) {
    let tiny = ParameterTable::decode_exact(&tiny.raw["parameters.nbe"]).unwrap();
    let launch = ParameterTable::decode_exact(&launch.raw["parameters.nbe"]).unwrap();
    // Prepared-profile IDs (06 policy 1 delta). The tiny ID is the one in
    // spec/traces/00-genesis.json.
    assert_eq!(
        tiny.hash(),
        id("4127c1db83e2135c6b1744f766061f4a497fd09b4eaef9fc98107f8b17f03fe7")
    );
    assert_eq!(
        launch.hash(),
        id("33dd59090255bfe5347f25c37812912783b439712d70837ab92cfad835ed3b03")
    );
    assert_eq!(tiny.rows().len(), 176);
    assert_eq!(launch.rows().len(), 176);
    assert_eq!(tiny.encode_to_vec(), TINY_TABLE);
    assert_eq!(launch.encode_to_vec(), hex(FULL_TABLE));
    let six = [
        ("InitialWork", 8, 6_000_000),
        ("WorkMin", 1, 1_024),
        ("Segments", 4, 1_024),
        ("Steps", 32, 16_777_216),
        ("StampBits", 8, 20),
        ("FreeBits", 1, 4),
    ];
    for (name, t, l) in six {
        assert_eq!(tiny.value(6, name), Some(t));
        assert_eq!(launch.value(6, name), Some(l));
    }
    for (private, proposed) in tiny.rows().iter().zip(launch.rows()) {
        assert_eq!(
            (
                &private.name,
                private.file,
                private.low,
                private.high,
                &private.unit
            ),
            (
                &proposed.name,
                proposed.file,
                proposed.low,
                proposed.high,
                &proposed.unit
            )
        );
        assert_eq!(
            private.value != proposed.value,
            six.iter()
                .any(|(name, _, _)| proposed.file == 6 && proposed.name.as_str() == *name)
        );
        // Some scalar endpoints are ruled out by joint constraints. At
        // those endpoints require the decoder to get past scalar admission.
        let mut points = Vec::new();
        for end in [proposed.low, proposed.high] {
            if let Some(below) = end.checked_sub(1) {
                points.push(below);
            } else {
                assert_eq!(end.checked_sub(1), None);
            }
            points.push(end);
            if let Some(above) = end.checked_add(1) {
                points.push(above);
            }
        }
        let name = proposed.name.as_str();
        for value in points {
            let result = launch.with_values(&[(proposed.file, name, value)]);
            assert_eq!(
                matches!(
                    result,
                    Err(nacre_codec::Error::InvalidValue(
                        "parameter value, range or unit"
                    ))
                ),
                !(proposed.low..=proposed.high).contains(&value),
                "{}/{} at {value}",
                proposed.file,
                name,
            );
        }
    }
}

// 06 rejects the historical fixture IDs and any prepared/active substitution,
// and 10 §2 admits no enabled genesis. Repin each table so the refusal comes
// from the table checks and not from a stale pin.
fn profile_tables(launch: &mut Fixture, tokenizer: &Path) {
    let docs = files();
    let definition = definition(launch.profile, &docs);
    for (table, reason) in [
        (hex(HISTORICAL_TABLE), "parameters.nbe has length 10888,"),
        (hex(OLD_TABLE), "parameters.nbe has length"),
        (hex(ACTIVE_TABLE), "ParameterTable values"),
    ] {
        launch.raw.insert("parameters.nbe", table);
        let repinned = launch.reference(NETWORK, TIME);
        assert_refusal(
            launch.run(&definition, &repinned.pins(launch.profile), tokenizer),
            reason,
        );
    }
    launch.raw.insert("parameters.nbe", hex(FULL_TABLE));
}

fn calibration(launch: &mut Fixture, tokenizer: &Path) {
    for (elapsed_ms, expected) in [
        (479_999, false),
        (480_000, true),
        (480_001, true),
        (719_999, true),
        (720_000, true),
        (720_001, false),
    ] {
        // At work 1024 the chance is exactly 1/1024, which gives
        // elapsed_ms / 1000 seconds for this rational rate.
        let rate = Rate {
            hashes: 1024 * 1000,
            seconds: elapsed_ms,
        };
        assert_eq!(genesis::in_time_band(1024, rate).unwrap(), expected);
    }
    for rate in [
        Rate {
            hashes: 0,
            seconds: 1,
        },
        Rate {
            hashes: 1,
            seconds: 0,
        },
    ] {
        assert!(genesis::initial_work(rate, 0).is_err());
    }
    for work in [0, 1, 2, (1 << 63) - 1, 1 << 63, (1 << 63) + 1] {
        assert_eq!(
            genesis::in_time_band(
                work,
                Rate {
                    hashes: 1,
                    seconds: 600
                }
            )
            .is_ok(),
            (1..=1 << 63).contains(&work)
        );
    }
    let original_rate = Rate {
        hashes: 10_000,
        seconds: 1,
    };
    assert_eq!(genesis::initial_work(original_rate, 0).unwrap(), 6_000_000);
    assert!(genesis::initial_work(original_rate, 1).is_err());
    // The measured rate sets the value: 960000 at 1600/s. A rate inside the
    // reference value's band calibrates its own value, not the reference.
    for (hashes, seconds, work) in [
        (1_600, 1, 960_000),
        (16_000, 10, 960_000),
        (1_601, 1, 960_600),
        (9_000, 1, 5_400_000),
        (11_000, 1, 6_600_000),
        (10_001, 1, 6_000_600),
    ] {
        let rate = Rate { hashes, seconds };
        assert_eq!(
            genesis::initial_work(rate, 0).unwrap(),
            work,
            "{hashes}/{seconds}"
        );
        assert!(genesis::in_time_band(work, rate).unwrap());
        // No later height takes a calibration.
        for height in [1, 2, u64::MAX] {
            assert!(genesis::initial_work(rate, height).is_err());
        }
    }
    assert!(
        genesis::in_time_band(
            6_000_000,
            Rate {
                hashes: 9_000,
                seconds: 1
            }
        )
        .unwrap()
    );
    for (hashes, work) in [
        (24_000_000, 12_000_000),
        (24_000_001, 12_000_001),
        (24_000_002, 12_000_001),
    ] {
        assert_eq!(
            genesis::initial_work(
                Rate {
                    hashes,
                    seconds: 1_200
                },
                0
            )
            .unwrap(),
            work
        );
    }
    for (hashes, expected) in [(1023, 1024), (1024, 1024), (1025, 1025)] {
        assert_eq!(
            genesis::initial_work(
                Rate {
                    hashes,
                    seconds: 600
                },
                0
            )
            .unwrap(),
            expected
        );
    }
    let max = 281_474_976_710_656;
    for (hashes, expected) in [(max - 1, max - 1), (max, max), (max + 1, max)] {
        assert_eq!(
            genesis::initial_work(
                Rate {
                    hashes,
                    seconds: 600
                },
                0
            )
            .unwrap(),
            expected
        );
    }
    assert!(
        genesis::initial_work(
            Rate {
                hashes: 1,
                seconds: 1
            },
            0
        )
        .is_err()
    );
    assert!(
        genesis::initial_work(
            Rate {
                hashes: 2 * max,
                seconds: 600
            },
            0
        )
        .is_err()
    );
    assert!(
        genesis::initial_work(
            Rate {
                hashes: u64::MAX,
                seconds: 1
            },
            0
        )
        .is_err()
    );

    let docs = files();
    let definition = definition(launch.profile, &docs);
    let default = launch.reference(NETWORK, TIME);
    let default_pins = default.pins(launch.profile);
    let before = launch.run(&definition, &default_pins, tokenizer).unwrap();
    let rate = Rate {
        hashes: 24_000_001,
        seconds: 1_200,
    };
    // Update just the independent table's numeric value in place.
    let bytes = launch.raw.get_mut("parameters.nbe").unwrap();
    let start = bytes
        .windows(11)
        .position(|bytes| bytes == b"InitialWork")
        .unwrap()
        + 11;
    assert_eq!(bytes[start..start + 16], 6_000_000u128.to_le_bytes());
    bytes[start..start + 16].copy_from_slice(&12_000_001u128.to_le_bytes());
    let calibrated = launch.reference(NETWORK, TIME);
    let mut pins = calibrated.pins(launch.profile);
    assert_refusal(
        launch.run(&definition, &pins, tokenizer),
        "ParameterTable values",
    );
    pins.calibration = Some(rate);
    let after = launch.run(&definition, &pins, tokenizer).unwrap();
    assert_eq!(after.history.next_work().unwrap(), 12_000_001);
    let changed = before
        .parameters
        .rows()
        .iter()
        .zip(after.parameters.rows())
        .filter_map(|(a, b)| (a != b).then_some((b.name.as_str(), b.value)))
        .collect::<Vec<_>>();
    assert_eq!(changed, [("InitialWork", 12_000_001)]);
    assert_ne!(before.bundle.genesis.hash(), after.bundle.genesis.hash());
    assert_ne!(
        before.bundle.genesis.parameters,
        after.bundle.genesis.parameters
    );
    assert_ne!(before.bundle.genesis.rules, after.bundle.genesis.rules);
    assert_ne!(
        before.bundle.genesis.initial_state,
        after.bundle.genesis.initial_state
    );
    assert_ne!(before.bundle.state.upgrade, after.bundle.state.upgrade);
    assert_eq!(
        before.bundle.genesis.zero_model,
        after.bundle.genesis.zero_model
    );
    launch.raw.insert("parameters.nbe", hex(FULL_TABLE));
}

// The launch definition takes only the 176-row plain table. A plain table
// with a 07 AuthorVesting row is no launch table; vesting exists only in the
// 193-row founding table, which the founding catalog selects on its own.
fn author_vesting_row_refused(launch: &mut Fixture, tokenizer: &Path) {
    let docs = files();
    let definition = definition(launch.profile, &docs);
    let encode = |mut rows: Vec<nacre_rules::ParameterRow>| {
        rows.sort_by_cached_key(Encode::encode_to_vec);
        let mut wire = vec![1, 0];
        nacre_codec::VarU64(rows.len() as u64).encode(&mut wire);
        for row in &rows {
            row.encode(&mut wire);
        }
        wire
    };
    for triple in [(1, 0, 1), (1, 1, 1)] {
        let mut rows = ParameterTable::default().rows().to_vec();
        rows.push(nacre_rules::ParameterRow {
            file: 7,
            name: nacre_codec::BoundedString::new("AuthorVesting".to_owned()).unwrap(),
            value: triple.0,
            low: triple.1,
            high: triple.2,
            unit: nacre_codec::BoundedString::new("flag".to_owned()).unwrap(),
        });
        let raw = encode(rows);
        assert_eq!(raw.len(), 12_152);
        assert!(ParameterTable::decode_exact(&raw).is_err());
        launch.raw.insert("parameters.nbe", raw);
        let vesting = launch.reference(NETWORK, TIME);
        assert_refusal(
            launch.run(&definition, &vesting.pins(launch.profile), tokenizer),
            "parameters.nbe has length 12152",
        );
    }
    let founding = ParameterTable::founding(nacre_rules::SafetyMoney::default())
        .unwrap()
        .encode_to_vec();
    let length = founding.len();
    launch.raw.insert("parameters.nbe", founding);
    let reference = launch.reference(NETWORK, TIME);
    assert_refusal(
        launch.run(&definition, &reference.pins(launch.profile), tokenizer),
        &format!("parameters.nbe has length {length}"),
    );
    launch.raw.insert("parameters.nbe", hex(FULL_TABLE));
}

// The founding catalog is its own launch: selector 10 on every file, the
// exact 193-row founding table, Pool 4 and the published SHA-256 source
// revision. The checked genesis opens its history on the founding rules.
// A founding definition with an opaque revision, a mixed selector, a plain
// table or a changed founding row is refused.
fn founding_definition(tokenizer: &Path) {
    let mut founding = Fixture::founding(Profile::NacreTiny);
    let revision = founding.source_revision();
    let docs: [Document<'static>; 16] = std::array::from_fn(|i| Document {
        name: FILES[i],
        version: fixture::FOUNDING_VERSIONS[i],
        revision,
    });
    let definition = Definition {
        spec_revision: revision,
        ..definition(founding.profile, &docs)
    };
    let reference = founding.reference(NETWORK, TIME);
    let pins = Pins {
        revision,
        ..reference.pins(founding.profile)
    };
    let checked = founding.run(&definition, &pins, tokenizer).unwrap();
    assert_checked(&checked, &pins);
    assert!(checked.parameters.is_founding());
    assert_eq!(checked.parameters.rows().len(), 193);
    assert_eq!(
        checked.bundle.genesis.pool,
        h(HashContext::ExamPool, &fixture::pool4())
    );
    assert!(checked.history.active().parameters.is_founding());

    // An opaque operator revision is no founding source revision.
    let opaque_docs = files().map(|file| Document {
        version: 10,
        ..file
    });
    let opaque = fixture::definition(founding.profile, &opaque_docs);
    assert_refusal(
        founding.run(&opaque, &reference.pins(founding.profile), tokenizer),
        "founding source revision",
    );
    // One prepared selector among the founding ones selects the prepared
    // catalog, which then refuses the remaining selectors.
    let mut mixed_docs = docs;
    mixed_docs[0].version = 8;
    let mixed = Definition {
        files: &mixed_docs,
        ..definition
    };
    assert_refusal(founding.run(&mixed, &pins, tokenizer), FILES[1]);
    // A plain table or a changed founding row under the founding catalog.
    let table = founding.raw["parameters.nbe"].clone();
    founding.raw.insert("parameters.nbe", TINY_TABLE.to_vec());
    assert_refusal(
        founding.run(&definition, &pins, tokenizer),
        "parameters.nbe has length 12084",
    );
    let mut changed = table.clone();
    *changed.last_mut().unwrap() ^= 1;
    founding.raw.insert("parameters.nbe", changed);
    assert!(founding.run(&definition, &pins, tokenizer).is_err());
    founding.raw.insert("parameters.nbe", table);
    assert!(founding.run(&definition, &pins, tokenizer).is_ok());

    // The founding definition launches network 1 on the production model
    // profile, and private test networks. No definition takes 0, 2 or 3,
    // and network 1 never takes the tiny profile. Production founds on the
    // Pool 4 policy 3 catalog.
    let launch = production_founding();
    let revision = launch.source_revision();
    let launch_docs: [Document<'static>; 16] = std::array::from_fn(|i| Document {
        name: FILES[i],
        version: fixture::FOUNDING_VERSIONS[i],
        revision,
    });
    for network in [0, 1, 2, 3, NETWORK] {
        let reference = launch.reference(network, TIME);
        let pins = Pins {
            revision,
            network,
            ..reference.pins(launch.profile)
        };
        let definition = Definition {
            network,
            spec_revision: revision,
            ..fixture::definition(launch.profile, &launch_docs)
        };
        let checked = launch.run(&definition, &pins, tokenizer);
        if matches!(network, 0 | 2 | 3) {
            assert_refusal(checked, "founding network ID");
            continue;
        }
        let checked = checked.unwrap();
        assert_checked(&checked, &pins);
        assert_eq!(checked.bundle.genesis.network.id(), network);
        assert!(checked.parameters.is_founding());
        assert!(checked.formats.catalog().iter().all(|f| f.version == 10));
    }
    let reference = founding.reference(1, TIME);
    let pins = Pins {
        revision: founding.source_revision(),
        network: 1,
        ..reference.pins(founding.profile)
    };
    let definition = Definition {
        network: 1,
        ..definition
    };
    assert_refusal(
        founding.run(&definition, &pins, tokenizer),
        "mainnet genesis model profile",
    );

    // The network is selected after the pins and document selectors: on
    // network 1 a changed pin or a mixed selector is reported as such, not
    // as a network ID. The loop above checks the same definition there.
    let reference = launch.reference(1, TIME);
    let pins = Pins {
        revision,
        network: 1,
        ..reference.pins(launch.profile)
    };
    let mainnet = Definition {
        network: 1,
        spec_revision: revision,
        ..fixture::definition(launch.profile, &launch_docs)
    };
    let retimed = Definition {
        time_ms: TIME + 1,
        ..mainnet
    };
    assert_refusal(
        launch.run(&retimed, &pins, tokenizer),
        "network, time or profile",
    );
    let mut mixed_docs = launch_docs;
    mixed_docs[0].version = 8;
    let mixed = Definition {
        files: &mixed_docs,
        ..mainnet
    };
    assert_refusal(launch.run(&mixed, &pins, tokenizer), FILES[1]);
}

/// The production founding definition on the test-only Pool 4 policy 3
/// text catalog, whose report names the policy's 1008 draw rows.
fn production_founding() -> Fixture {
    let catalog = text_catalog::text_catalog();
    let mut launch =
        Fixture::founding_with_catalog(Profile::Nacre, &catalog.pool_wire, &catalog.suites_wire);
    let rows = nacre_codec::exam::rows(nacre_codec::exam::TEXT_POLICY);
    let report = String::from_utf8(launch.raw[SPEC].clone())
        .unwrap()
        .replace("\"draw_rows\":1552", &format!("\"draw_rows\":{rows}"));
    launch.raw.insert(SPEC, report.into_bytes());
    launch
}

// A production founding definition binds the InitialWork measured at
// founding: the operator's parameters.nbe carries the value calibrated from
// the definition's rate (960000 at 1600/s) and every other row is the
// reference. The node derives the same value from the same rate, refuses a
// table or rate that disagrees, keeps tiny settings separate and opens the
// history on the committed value.
fn founding_calibration(tokenizer: &Path) {
    let money = nacre_rules::SafetyMoney::default();
    let mut launch = production_founding();
    let reference_table = launch.raw["parameters.nbe"].clone();
    let measured = ParameterTable::founding_measured(money, 960_000).unwrap();
    launch
        .raw
        .insert("parameters.nbe", measured.encode_to_vec());
    let revision = launch.source_revision();
    let docs: [Document<'static>; 16] = std::array::from_fn(|i| Document {
        name: FILES[i],
        version: fixture::FOUNDING_VERSIONS[i],
        revision,
    });
    let definition = Definition {
        network: 1,
        spec_revision: revision,
        ..fixture::definition(launch.profile, &docs)
    };
    let reference = launch.reference(1, TIME);
    let pins = Pins {
        revision,
        network: 1,
        ..reference.pins(launch.profile)
    };
    let rate = |hashes| Some(Rate { hashes, seconds: 1 });
    // No rate, or a rate that calibrates another value, refuses the table.
    for calibration in [None, rate(1_601), rate(10_000), rate(9_000)] {
        let pins = Pins {
            calibration,
            ..pins
        };
        assert_refusal(
            launch.run(&definition, &pins, tokenizer),
            "ParameterTable values",
        );
    }
    let calibrated = Pins {
        calibration: rate(1_600),
        ..pins
    };
    let checked = launch.run(&definition, &calibrated, tokenizer).unwrap();
    assert_checked(&checked, &calibrated);
    assert_eq!(checked.parameters, measured);
    assert_eq!(checked.history.next_work().unwrap(), 960_000);
    assert_eq!(checked.parameters.founding_policy(), Some(3));
    assert_eq!(checked.bundle.genesis.parameters, measured.hash());
    assert_eq!(checked.bundle.genesis.network.id(), 1);
    assert!(checked.history.active().parameters.is_founding());
    // The same rate over its own integer ratio.
    let ratio = Pins {
        calibration: Some(Rate {
            hashes: 16_000,
            seconds: 10,
        }),
        ..calibrated
    };
    assert_eq!(
        launch
            .run(&definition, &ratio, tokenizer)
            .unwrap()
            .bundle
            .genesis,
        checked.bundle.genesis
    );
    // A measured table with one other changed row, under its own pins.
    let work_min = measured.with_values(&[(6, "WorkMin", 1_025)]).unwrap();
    launch
        .raw
        .insert("parameters.nbe", work_min.encode_to_vec());
    let repinned = launch.reference(1, TIME);
    let mut changed = repinned.pins(launch.profile);
    (changed.revision, changed.network, changed.calibration) = (revision, 1, rate(1_600));
    assert_refusal(
        launch.run(&definition, &changed, tokenizer),
        "ParameterTable values",
    );
    // The reference table under the reference pins needs no rate, and the
    // 10000/s rate calibrates exactly that table.
    launch.raw.insert("parameters.nbe", reference_table);
    let uncalibrated = launch.reference(1, TIME);
    let mut plain = uncalibrated.pins(launch.profile);
    (plain.revision, plain.network) = (revision, 1);
    let base = launch.run(&definition, &plain, tokenizer).unwrap();
    assert_eq!(base.history.next_work().unwrap(), 6_000_000);
    assert_ne!(base.bundle.genesis.hash(), checked.bundle.genesis.hash());
    assert_eq!(base.bundle.genesis.pool, checked.bundle.genesis.pool);
    assert_eq!(
        base.bundle.genesis.zero_model,
        checked.bundle.genesis.zero_model
    );
    plain.calibration = rate(10_000);
    assert_eq!(
        launch
            .run(&definition, &plain, tokenizer)
            .unwrap()
            .bundle
            .genesis,
        base.bundle.genesis
    );
    plain.calibration = rate(1_600);
    assert_refusal(
        launch.run(&definition, &plain, tokenizer),
        "ParameterTable values",
    );

    // Tiny settings stay separate: the tiny founding takes no rate.
    let tiny = Fixture::founding(Profile::NacreTiny);
    let revision = tiny.source_revision();
    let tiny_docs: [Document<'static>; 16] = std::array::from_fn(|i| Document {
        name: FILES[i],
        version: fixture::FOUNDING_VERSIONS[i],
        revision,
    });
    let tiny_definition = Definition {
        spec_revision: revision,
        ..fixture::definition(tiny.profile, &tiny_docs)
    };
    let tiny_reference = tiny.reference(NETWORK, TIME);
    let mut tiny_pins = tiny_reference.pins(tiny.profile);
    tiny_pins.revision = revision;
    tiny.run(&tiny_definition, &tiny_pins, tokenizer).unwrap();
    tiny_pins.calibration = rate(1_600);
    assert_refusal(
        tiny.run(&tiny_definition, &tiny_pins, tokenizer),
        "tiny calibration",
    );
}

struct Temp(PathBuf);

impl Temp {
    fn new() -> Self {
        let mut nonce = [0; 32];
        getrandom::fill(&mut nonce).unwrap();
        let path = std::env::temp_dir().join(format!("nacre-pilot-definition-{}", hex_id(nonce)));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}

impl Drop for Temp {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

fn approved_files(fixture: &Fixture, tokenizer: &Path) {
    let root = Temp::new();
    for (&name, bytes) in &fixture.raw {
        fs::write(root.0.join(name), bytes).unwrap();
    }
    let docs = files();
    let definition = definition(fixture.profile, &docs);
    let reference = fixture.reference(NETWORK, TIME);
    let pins = reference.pins(fixture.profile);
    let read = |root: &Path| {
        genesis::verify(
            &definition,
            Some(&pins),
            |name| {
                let file = fs::File::open(root.join(name))?;
                let metadata = file.metadata()?;
                if !metadata.is_file() {
                    return Err(io::ErrorKind::InvalidData.into());
                }
                Ok((metadata.len(), file))
            },
            tokenizer,
            SLACK,
            &Budget::new(|| {
                Ok(Capacity {
                    parallelism: nacre_host::available_parallelism()?,
                    available_bytes: nacre_host::available_memory()?,
                    byte_limit: u64::MAX,
                })
            }),
        )
    };
    #[cfg(windows)]
    let checked = nacre_host::windows::files::Directory::open(&root.0)
        .unwrap()
        .with_native_path(|path| Ok(read(path)))
        .unwrap();
    #[cfg(not(windows))]
    let checked = read(&root.0);
    assert_checked(&checked.unwrap(), &pins);

    // The tiny replay digest is a different convention from the opaque
    // immutable revision supplied to this verifier.
    let raw = FILES.map(|name| fixture.raw[name].as_slice());
    let documents = nacre_rules::GenesisDocuments::from_raw(&fixture.raw[SPEC], raw).unwrap();
    assert_ne!(documents.source_revision(), pins.revision);
}

fn tokenizer_files(dir: &Path) {
    let pin = TokenizerBundle::pinned().unwrap();
    let tokenizer =
        nacre_text::Tokenizer::load(dir).expect("all three profile 0 artifacts must load");
    assert_eq!(
        tokenizer.id(),
        id("f3f6ed0c91b5c129ec31d3541d758f19cd694a0e473a8eeff9c3ec1aed82c1dd")
    );
    let tmp = Temp::new();
    for (artifact, exact) in nacre_text::ARTIFACTS
        .into_iter()
        .zip([20_217_442, 761, 10_950])
    {
        assert_eq!(artifact.length, exact);
        let copy = tmp.0.join(artifact.name);
        for length in [exact - 1, exact, exact + 1] {
            fs::copy(dir.join(artifact.name), &copy).unwrap();
            fs::OpenOptions::new()
                .write(true)
                .open(&copy)
                .unwrap()
                .set_len(length)
                .unwrap();
            assert_eq!(
                pin.verify_file(&tmp.0, artifact.sha256).is_ok(),
                length == exact,
                "{}",
                artifact.name
            );
        }
    }
}

fn budgets(tiny: &mut Fixture, tokenizer: &Path) {
    let docs = files();
    let definition = definition(tiny.profile, &docs);
    let r = tiny.reference(NETWORK, TIME);
    let pins = r.pins(tiny.profile);
    let raw = tiny
        .raw
        .values()
        .map(|bytes| bytes.len() as u64)
        .sum::<u64>();
    let output = [
        &r.formats, &r.model, &r.state, &r.upgrade, &r.rules, &r.genesis,
    ]
    .into_iter()
    .map(|bytes| bytes.len() as u64)
    .sum::<u64>();
    let input = raw + 20_217_442 + 761 + 10_950;
    let expected = Bytes {
        input,
        output,
        scratch: input + output + 2 * 12_084 + r.model.len() as u64 + CHUNK_BYTES as u64,
    };
    let reached = Cell::new(0);
    let run = |budget, host: &Budget| {
        genesis::verify(
            &definition,
            Some(&pins),
            |name| tiny.open(name, &reached),
            tokenizer,
            budget,
            host,
        )
    };
    let capacity = host(expected.scratch);
    let measured = run(SLACK, &capacity).unwrap();
    assert_eq!(measured.bytes, expected);
    assert_eq!(reached.get(), raw);
    for (kind, demand) in [
        ("input", input),
        ("scratch", expected.scratch),
        ("output", output),
    ] {
        for available in [demand - 1, demand, demand + 1] {
            reached.set(0);
            let mut limit = SLACK;
            match kind {
                "input" => limit.input = available,
                "scratch" => limit.scratch = available,
                _ => limit.output = available,
            }
            let result = run(limit, &capacity);
            if available < demand {
                assert!(
                    matches!(result, Err(Error::Budget { kind: failed, needed, available: left }) if failed == kind && needed == demand && left == available)
                );
                assert_eq!(reached.get(), 0);
            } else {
                let checked = result.unwrap();
                assert_eq!(checked.bytes, expected);
                assert_eq!(checked.bundle, measured.bundle);
                assert_eq!(reached.get(), raw);
            }
        }
    }
    for provision in [expected.scratch - 1, expected.scratch, expected.scratch + 1] {
        let result = run(SLACK, &host(provision));
        assert_eq!(result.is_ok(), provision >= expected.scratch);
    }
    assert_eq!(genesis::sum([0, 0, 1]).unwrap(), 1);
    assert_eq!(genesis::sum([u64::MAX - 2, 1, 1]).unwrap(), u64::MAX);
    assert!(matches!(
        genesis::sum([u64::MAX - 2, 1, 1, 1]),
        Err(Error::Overflow)
    ));

    // The failed codec check releases the host reservation. A repeat at the
    // exact caller and host allowance must read and derive identical bytes.
    assert_refusal(
        genesis::verify(
            &definition,
            Some(&pins),
            |name| {
                let (size, reader) = tiny.open(name, &reached)?;
                let size = size - u64::from(name == FILES[0]);
                Ok((size, reader))
            },
            tokenizer,
            expected,
            &capacity,
        ),
        "approved reader length",
    );
    assert_eq!(run(expected, &capacity).unwrap().bundle, measured.bundle);

    for name in FILES {
        tiny.raw.get_mut(name).unwrap().extend([b'x'; 4096]);
    }
    let larger = tiny.reference(NETWORK, TIME);
    let larger_pins = larger.pins(tiny.profile);
    let run_larger = |limit| {
        genesis::verify(
            &definition,
            Some(&larger_pins),
            |name| tiny.open(name, &reached),
            tokenizer,
            limit,
            &host(u64::MAX),
        )
    };
    assert_refusal(run_larger(expected), "input");
    let checked = run_larger(SLACK).unwrap();
    assert_eq!(checked.bytes.input, input + 16 * 4096);
    assert_eq!(checked.bytes.scratch, expected.scratch + 16 * 4096);
    assert_eq!(checked.bytes.output, output);
    assert_eq!(run_larger(checked.bytes).unwrap().bundle, checked.bundle);
}

fn zero_model_vector(model: Hash) {
    let weights = Weights::zero(Config::nacre_tiny()).unwrap();
    let scorer = Scorer::from_weights(&weights).unwrap();
    assert_eq!(scorer.quantized_weights().model_hash(), model);
    let logits = scorer.session().unwrap().push(0).unwrap();
    assert_eq!(logits.len(), 154_880);
    assert!(logits.iter().all(|&logit| logit == 0));
    let uniform = nacre_scorer::nonlinear::softmax(&logits).unwrap();
    assert!(
        uniform
            .masses()
            .iter()
            .all(|&mass| u64::from(mass) * 154_880 == uniform.sum())
    );
    assert_eq!(
        nacre_scorer::token_loss(&logits, 0).unwrap(),
        51_326_602_525
    );
    assert_eq!(
        nacre_scorer::generate(&[0], 1, Mode::Greedy, |_| Ok(logits.clone()))
            .unwrap()
            .ids,
        [0],
    );
}

#[test]
fn pilot_domain_raw_definition() {
    let tokenizer = PathBuf::from(
        std::env::var_os("NACRE_TEXT_TOKENIZER_DIR").expect("profile 0 directory required"),
    );
    tokenizer_files(&tokenizer);
    let docs = files();
    let mut tiny = Fixture::new(Profile::NacreTiny);
    let mut launch = Fixture::new(Profile::Nacre);
    for fixture in [&tiny, &launch] {
        let reference = fixture.reference(NETWORK, TIME);
        let pins = reference.pins(fixture.profile);
        let checked = fixture
            .run(&definition(fixture.profile, &docs), &pins, &tokenizer)
            .unwrap();
        assert_checked(&checked, &pins);
        if fixture.profile == Profile::NacreTiny {
            zero_model_vector(checked.bundle.genesis.zero_model);
        }
    }
    approved_files(&tiny, &tokenizer);
    network_selectors(&tiny, &tokenizer);
    source_selectors(&mut tiny, &tokenizer);
    pinned_records(&mut tiny, &launch, &tokenizer);
    parameter_ranges(&tiny, &launch);
    profile_tables(&mut launch, &tokenizer);
    calibration(&mut launch, &tokenizer);
    author_vesting_row_refused(&mut launch, &tokenizer);
    founding_calibration(&tokenizer);
    founding_definition(&tokenizer);
    budgets(&mut tiny, &tokenizer);
}
