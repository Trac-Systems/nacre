//! Founding safety catalog, table and selectors, and the founding capacity
//! arithmetic, on disposable inputs.

use std::{fs, path::Path};

use nacre_codec::{Decode, Encode, Error, Network};
use nacre_model::Profile;
use nacre_rules::{
    DEFINITION_PATHS, FOUNDING_ADDITIONS, Format, Formats, FoundingPool, FoundingProfile,
    GENESIS_BYTES, GenesisBundle, GenesisDocuments, MONEY_RANGES, ParameterRow, ParameterTable,
    PoolCommitments, STATE_BYTES, SafetyMoney,
    capacity::{
        CapacityParameters, Exponents, Maxima, MigrationLimits, MigrationWork, SafetyPrice,
        SwitchCeilings, ZeroBond, check_migration, check_safety_after_decay, safety_budget,
        safety_envelope, safety_keep, safety_slot_bytes,
    },
    founding, verify_founding,
};

const POOL: &[u8] = include_bytes!("fixtures/pool.nbe");
const SUITES: &[u8] = include_bytes!("fixtures/suites.nbe");

fn sources() -> (Vec<u8>, [Vec<u8>; 16]) {
    let spec = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../spec");
    let document = fs::read(spec.join("16-safety.md")).unwrap();
    let definitions = DEFINITION_PATHS.map(|name| fs::read(spec.join(name)).unwrap());
    (document, definitions)
}

/// The Pool 4 form of the stored Pool 2 fixture: policy 2, generator 1, quota 8.
fn pool4(policy: u16) -> Vec<u8> {
    let mut raw = vec![4, 0, 0];
    raw.extend(policy.to_le_bytes());
    raw.extend_from_slice(&POOL[5..]);
    raw.extend([1, 0, 8]);
    raw
}

/// The empty Suites 2 of the text founding base: buckets 7..24, each empty.
fn text_suites() -> &'static [u8] {
    static SUITES: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();
    SUITES.get_or_init(|| {
        let mut suites = 2u16.encode_to_vec();
        nacre_codec::VarU64(18).encode(&mut suites);
        for kind in 7u8..25 {
            kind.encode(&mut suites);
            0u32.encode(&mut suites);
            nacre_codec::VarU64(0).encode(&mut suites);
        }
        suites
    })
}

/// A synthetic Pool 4 under policy 3 over the empty Suites: kinds 0..4
/// and 6 at their quotas with distinct shard IDs, kind 5 empty. Only the
/// direct roots are read here, never the shards.
fn text_pool() -> Vec<u8> {
    let quotas = nacre_codec::exam::TEXT_QUOTAS;
    let mut raw = vec![4, 0, 0];
    raw.extend(nacre_codec::exam::TEXT_POLICY.to_le_bytes());
    nacre_codec::VarU64(7).encode(&mut raw);
    for kind in 0u8..7 {
        let count = quotas[usize::from(kind)];
        kind.encode(&mut raw);
        count.encode(&mut raw);
        let shards = count.div_ceil(1024);
        nacre_codec::VarU64(u64::from(shards)).encode(&mut raw);
        for shard in 0..shards {
            raw.extend([kind, shard as u8, 3].repeat(10));
            raw.extend([kind, 3]);
        }
    }
    nacre_codec::h(nacre_codec::HashContext::ExamSuites, text_suites()).encode(&mut raw);
    raw.extend([1, 0, 8]);
    raw
}

/// The founding Pool of a model profile: policy 3 for production and the
/// policy 2 form of the stored fixture for tiny.
fn founding_pool(model: Profile) -> Vec<u8> {
    match model {
        Profile::Nacre => text_pool(),
        Profile::NacreTiny => pool4(2),
    }
}

fn network() -> Network {
    Network::from_id(u32::from_le_bytes(*b"NT1\0")).unwrap()
}

fn profile(model: Profile, pool: &[u8]) -> FoundingProfile<'_> {
    FoundingProfile {
        network: network(),
        time_ms: 1_800_000_000_000,
        model,
        pool,
        // The Suites follow the Pool's policy.
        suites: if pool.get(3..5) == Some(&[3, 0][..]) {
            text_suites()
        } else {
            SUITES
        },
    }
}

fn encode_rows(rows: &[ParameterRow]) -> Vec<u8> {
    let mut wire = 1u16.encode_to_vec();
    nacre_codec::VarU64(rows.len() as u64).encode(&mut wire);
    for row in rows {
        row.encode(&mut wire);
    }
    wire
}

fn mutated(table: &ParameterTable, change: impl FnOnce(&mut Vec<ParameterRow>)) -> Vec<u8> {
    let mut rows = table.rows().to_vec();
    change(&mut rows);
    rows.sort_by_cached_key(Encode::encode_to_vec);
    encode_rows(&rows)
}

fn set(rows: &mut [ParameterRow], file: u8, name: &str, triple: (u128, u128, u128)) {
    let row = rows
        .iter_mut()
        .find(|row| row.file == file && row.name.as_str() == name)
        .unwrap();
    (row.value, row.low, row.high) = triple;
}

#[test]
fn reject_partial_founder() {
    let table = ParameterTable::founding(SafetyMoney::default()).unwrap();
    let wire = table.encode_to_vec();
    assert_eq!(&wire[..4], &[1, 0, 0xc1, 1]);
    assert_eq!(table.rows().len(), 193);
    assert!(table.is_founding());
    assert_eq!(ParameterTable::decode_founding(&wire).unwrap(), table);
    // The prepared decoder never selects the founding schema from the bytes.
    assert!(ParameterTable::decode_exact(&wire).is_err());
    let version = table.row(6, "Version").unwrap();
    assert_eq!((version.value, version.low, version.high), (8, 8, 8));
    for def in FOUNDING_ADDITIONS {
        let row = table.row(def.file, def.name).unwrap();
        assert_eq!(
            (row.low, row.high, row.unit.as_str()),
            (row.value, row.value, def.unit)
        );
    }
    for def in MONEY_RANGES {
        assert_eq!(table.value(def.file, def.name), Some(def.value));
    }

    // Remove any one row.
    for i in 0..table.rows().len() {
        let mut rows = table.rows().to_vec();
        rows.remove(i);
        assert!(
            ParameterTable::decode_founding(&encode_rows(&rows)).is_err(),
            "row {i}"
        );
    }
    let rejects = [
        mutated(&table, |rows| set(rows, 7, "AuthorVesting", (1, 0, 1))),
        mutated(&table, |rows| set(rows, 7, "AuthorVesting", (0, 0, 0))),
        mutated(&table, |rows| set(rows, 5, "OutcomeEnabled", (1, 0, 1))),
        mutated(&table, |rows| set(rows, 6, "SampleNumerator", (2, 1, 1024))),
        mutated(&table, |rows| {
            set(rows, 6, "SampleDenominator", (16, 1, 1024))
        }),
        mutated(&table, |rows| set(rows, 6, "SampleMin", (2, 1, 32))),
        mutated(&table, |rows| set(rows, 6, "Version", (6, 6, 6))),
        mutated(&table, |rows| set(rows, 6, "Version", (7, 7, 7))),
        mutated(&table, |rows| set(rows, 6, "CoveragePage", (5, 5, 5))),
        mutated(&table, |rows| set(rows, 7, "SafetyFundBps", (100, 25, 200))),
        mutated(&table, |rows| {
            set(rows, 7, "SafetyFundBps", (201, 201, 201))
        }),
        mutated(&table, |rows| {
            set(rows, 7, "RepairPayment", (3_000_000, 3_000_000, 3_000_000))
        }),
        // Repeat Version with the prepared triple beside the founding one.
        mutated(&table, |rows| {
            let mut old = rows
                .iter()
                .find(|r| r.file == 6 && r.name.as_str() == "Version")
                .unwrap()
                .clone();
            (old.value, old.low, old.high) = (6, 6, 6);
            rows[0] = old;
        }),
    ];
    for (i, raw) in rejects.iter().enumerate() {
        assert!(ParameterTable::decode_founding(raw).is_err(), "case {i}");
    }
    // The earlier inventories never decode as a founding table.
    assert!(ParameterTable::decode_founding(&ParameterTable::default().encode_to_vec()).is_err());
    assert!(table.with_values(&[(5, "OutcomeEnabled", 1)]).is_err());
    assert!(table.with_values(&[(7, "VestStep", 4384)]).is_err());

    // Only the bound money values build a founding table; one unit on
    // either side of any of them is refused. The bound values satisfy the
    // self-report cycle bound max(1000000, 1000000) + 2000000 < 4000000.
    let bound = SafetyMoney::default();
    assert!(ParameterTable::founding(bound).is_ok());
    for (index, def) in MONEY_RANGES.iter().enumerate() {
        for value in [def.value - 1, def.value + 1] {
            let mut money = bound;
            *[
                &mut money.fund_bps,
                &mut money.finder_bps,
                &mut money.finder_minimum,
                &mut money.repair_payment,
                &mut money.author_pledge,
                &mut money.reporter_principal,
            ][index] = value;
            assert_eq!(
                ParameterTable::founding(money),
                Err(Error::InvalidValue("founding money terms")),
                "{} = {value}",
                def.name
            );
        }
    }
    assert_eq!(SafetyMoney::bp(385_802, 100), Some(3_858));
    assert_eq!(SafetyMoney::bp(u128::MAX, 10_000), Some(u128::MAX));
    assert_eq!(SafetyMoney::bp(u128::MAX, 10_001), None);

    let (document, definitions) = sources();
    let raw = definitions.each_ref().map(Vec::as_slice);
    let pool = pool4(2);
    let text = text_pool();
    let bundle = founding(&document, raw, &table, profile(Profile::Nacre, &text)).unwrap();
    let formats = bundle.formats();
    assert_eq!(formats.catalog().len(), 16);
    assert!(formats.catalog().iter().all(|format| format.version == 10));
    assert_eq!((formats.vm, formats.retirement), (None, None));
    assert_eq!(bundle.genesis.encode_to_vec().len(), GENESIS_BYTES);
    assert_eq!(GENESIS_BYTES, 274);
    assert_eq!(bundle.state.encode_to_vec().len(), STATE_BYTES);
    assert_eq!(STATE_BYTES, 131);
    assert_eq!(bundle.rules.predecessor, [0; 32]);
    assert_eq!(bundle.rules.bridge, None);
    assert_eq!(bundle.rules.parameters, table.hash());
    assert_eq!(
        bundle.rules.guards,
        FoundingPool::from_raw(&text, text_suites())
            .unwrap()
            .guards()
    );
    let roots = FoundingPool::from_raw(&text, text_suites()).unwrap();
    assert_eq!((roots.policy(), roots.rows()), (3, 1008));
    assert_eq!(bundle.upgrade.active, bundle.genesis.rules);
    assert!(bundle.upgrade.proposals().is_empty());
    assert_eq!(
        (
            bundle.state.ledger,
            bundle.state.supply,
            bundle.state.epoch_supply,
            bundle.state.tail
        ),
        ([0; 32], 0, 0, false)
    );
    assert_eq!(bundle.state.minimum, bundle.zero_model.stats().parameters);
    verify_founding(&bundle, &bundle.genesis, &bundle.rules, formats, &table).unwrap();
    assert_eq!(
        Formats::decode_exact(&formats.encode_to_vec()).unwrap(),
        *formats
    );

    // Pool policy 0 or 1, policy 2 under production, a stored Pool 2 or a
    // changed generator.
    for bad in [pool4(0), pool4(1), pool4(2), POOL.to_vec(), {
        let mut raw = pool4(2);
        let at = raw.len() - 3;
        raw[at] = 2;
        raw
    }] {
        assert!(founding(&document, raw, &table, profile(Profile::Nacre, &bad)).is_err());
    }
    // A prepared table or the prepared genesis never yields founding roots.
    assert!(
        founding(
            &document,
            raw,
            &ParameterTable::default(),
            profile(Profile::Nacre, &text)
        )
        .is_err()
    );
    let prepared = GenesisBundle::build(
        network(),
        1_800_000_000_000,
        Profile::Nacre,
        &GenesisDocuments::from_raw(&document, raw).unwrap(),
        &ParameterTable::default(),
        PoolCommitments::from_raw(POOL, SUITES).unwrap(),
    )
    .unwrap();
    assert_ne!(prepared.genesis.rules, bundle.genesis.rules);
    assert!(verify_founding(&bundle, &prepared.genesis, &prepared.rules, formats, &table).is_err());
    let mut mainnet = profile(Profile::NacreTiny, &pool);
    let tiny_table = ParameterTable::founding_tiny(SafetyMoney::default()).unwrap();
    founding(&document, raw, &tiny_table, mainnet).unwrap();
    mainnet.network = Network::Mainnet;
    assert!(founding(&document, raw, &tiny_table, mainnet).is_err());
    // Tiny founds only on policy 2.
    assert!(
        founding(
            &document,
            raw,
            &tiny_table,
            profile(Profile::NacreTiny, &text)
        )
        .is_err()
    );
    // The tiny table, without the upgrade bootstrap, never founds the main network.
    let mut production = profile(Profile::Nacre, &text);
    production.network = Network::Mainnet;
    assert!(founding(&document, raw, &tiny_table, production).is_err());

    // A seventeenth Format entry.
    let mut extra = formats.catalog().to_vec();
    extra.push(Format {
        file: 16,
        version: 10,
        definition: [0; 32],
    });
    assert!(Formats::new(extra, None, None).is_err());

    // One extra final newline changes the source and document pins.
    let mut longer = definitions.clone();
    longer[6].push(b'\n');
    let changed = founding(
        &document,
        longer.each_ref().map(Vec::as_slice),
        &table,
        profile(Profile::Nacre, &text),
    )
    .unwrap();
    assert_ne!(
        changed.documents.source_revision(),
        bundle.documents.source_revision()
    );
    assert_ne!(changed.rules.formats, bundle.rules.formats);
    assert!(
        changed
            .documents
            .verify_source_revision(bundle.documents.source_revision())
            .is_err()
    );
    assert!(
        verify_founding(
            &bundle,
            &changed.genesis,
            &changed.rules,
            changed.formats(),
            &table
        )
        .is_err()
    );
    let mut doc = document.clone();
    doc.push(b'\n');
    let changed = founding(&doc, raw, &table, profile(Profile::Nacre, &text)).unwrap();
    assert_ne!(changed.rules.spec_hash, bundle.rules.spec_hash);
    assert_ne!(changed.genesis.hash(), bundle.genesis.hash());

    // Each network recomputes its own pins.
    let tiny = founding(
        &document,
        raw,
        &tiny_table,
        profile(Profile::NacreTiny, &pool),
    )
    .unwrap();
    assert_ne!(tiny.rules.scorer, bundle.rules.scorer);
    assert_ne!(tiny.genesis.hash(), bundle.genesis.hash());
    assert_eq!(tiny_table.value(6, "Steps"), Some(32));
    assert_eq!(tiny_table.rows().len(), 193);
}

/// A founding genesis accepts only the starting inventory of its own model
/// profile: the six tiny puzzle overrides exactly on tiny, with the table's
/// own six money terms.
#[test]
fn founding_table_matches_its_profile() {
    let (document, definitions) = sources();
    let raw = definitions.each_ref().map(Vec::as_slice);
    let pool = pool4(2);
    let money = SafetyMoney::default();
    let production = ParameterTable::founding(money).unwrap();
    let tiny = ParameterTable::founding_tiny(money).unwrap();
    assert_eq!(
        (production.value(6, "Steps"), tiny.value(6, "Steps")),
        (Some(16_777_216), Some(32))
    );
    assert_eq!((production.rows().len(), tiny.rows().len()), (193, 193));
    for (table, model, accepted) in [
        (&tiny, Profile::NacreTiny, true),
        (&production, Profile::NacreTiny, false),
        (&production, Profile::Nacre, true),
        (&tiny, Profile::Nacre, false),
    ] {
        let pool = founding_pool(model);
        assert_eq!(
            founding(&document, raw, table, profile(model, &pool)).is_ok(),
            accepted
        );
    }
    // One changed puzzle value alone, otherwise a valid founding table.
    let steps = tiny.with_values(&[(6, "Steps", 64)]).unwrap();
    assert!(steps.is_founding());
    assert!(founding(&document, raw, &steps, profile(Profile::NacreTiny, &pool)).is_err());
    // Other money terms build no founding table on either profile.
    for fund_bps in [99, 101] {
        let other = SafetyMoney { fund_bps, ..money };
        assert!(ParameterTable::founding_tiny(other).is_err());
        assert!(ParameterTable::founding(other).is_err());
    }

    // Genesis verification checks the same table against the zero model's
    // profile and the RuleSet pin.
    let bundle = founding(&document, raw, &tiny, profile(Profile::NacreTiny, &pool)).unwrap();
    let verify = |table| {
        verify_founding(
            &bundle,
            &bundle.genesis,
            &bundle.rules,
            bundle.formats(),
            table,
        )
    };
    verify(&tiny).unwrap();
    for table in [&production, &steps] {
        assert!(verify(table).is_err());
    }
}

/// A production founding table binds the InitialWork measured at founding
/// (960000 at 1600/s here) with every other row the reference. It founds on
/// policy 3 with the same catalog, scorer, tokenizer, formats and zero
/// model roots as the reference table; only the table and the roots that
/// commit it change. Verification takes the table the genesis commits and
/// refuses a substituted InitialWork or any other changed row.
#[test]
fn measured_production_initial_work() {
    let (document, definitions) = sources();
    let raw = definitions.each_ref().map(Vec::as_slice);
    let money = SafetyMoney::default();
    let reference = ParameterTable::founding(money).unwrap();
    let measured = ParameterTable::founding_measured(money, 960_000).unwrap();
    let tiny = ParameterTable::founding_tiny(money).unwrap();
    assert_eq!(reference.value(6, "InitialWork"), Some(6_000_000));
    assert_eq!(measured.value(6, "InitialWork"), Some(960_000));
    let changed: Vec<_> = reference
        .rows()
        .iter()
        .zip(measured.rows())
        .filter(|(a, b)| a != b)
        .map(|(a, b)| (b.file, b.name.as_str(), a.value, b.value, b.low, b.high))
        .collect();
    assert_eq!(
        changed,
        [(6, "InitialWork", 6_000_000, 960_000, 1, 1 << 63)]
    );
    assert_eq!(
        ParameterTable::founding_measured(money, 6_000_000).unwrap(),
        reference
    );
    assert_eq!(
        measured.encode_to_vec().len(),
        reference.encode_to_vec().len()
    );
    assert_eq!(
        ParameterTable::decode_founding(&measured.encode_to_vec()).unwrap(),
        measured
    );

    // The profile check and the policy: production with either work on
    // policy 3, the tiny table alone on policy 2.
    for table in [&reference, &measured] {
        table.check_founding_profile(false).unwrap();
        assert!(table.check_founding_profile(true).is_err());
        assert_eq!(table.founding_policy(), Some(3));
    }
    tiny.check_founding_profile(true).unwrap();
    assert!(tiny.check_founding_profile(false).is_err());
    assert_eq!(tiny.founding_policy(), Some(2));
    // The measured value spans exactly WorkMin..=WorkMax.
    for (work, valid) in [
        (1_023, false),
        (1_024, true),
        (281_474_976_710_656, true),
        (281_474_976_710_657, false),
    ] {
        let table = ParameterTable::founding_measured(money, work);
        assert_eq!(table.is_ok(), valid, "{work}");
        if let Ok(table) = table {
            table.check_founding_profile(false).unwrap();
            assert_eq!(table.founding_policy(), Some(3));
        }
    }
    // Tiny settings stay separate: a tiny table with another InitialWork,
    // or a measured table with one tiny override, is neither profile.
    let tiny_work = tiny.with_values(&[(6, "InitialWork", 9)]).unwrap();
    let mixed = measured.with_values(&[(6, "Steps", 32)]).unwrap();
    let work_min = measured.with_values(&[(6, "WorkMin", 1)]).unwrap();
    for table in [&tiny_work, &mixed, &work_min] {
        assert!(table.check_founding_profile(false).is_err());
        assert!(table.check_founding_profile(true).is_err());
        assert_eq!(table.founding_policy(), Some(2));
    }

    let text = text_pool();
    let founded = |table| founding(&document, raw, table, profile(Profile::Nacre, &text));
    let base = founded(&reference).unwrap();
    let bundle = founded(&measured).unwrap();
    assert_eq!(founded(&measured).unwrap(), bundle);
    let (a, b) = (&base.rules, &bundle.rules);
    assert_eq!(
        (
            a.spec_hash,
            a.formats,
            a.tokenizer,
            a.scorer,
            a.pool,
            a.guards
        ),
        (
            b.spec_hash,
            b.formats,
            b.tokenizer,
            b.scorer,
            b.pool,
            b.guards
        )
    );
    assert_eq!(
        (a.reward_table, a.predecessor, a.bridge),
        (b.reward_table, b.predecessor, b.bridge)
    );
    assert_eq!(base.genesis.zero_model, bundle.genesis.zero_model);
    assert_eq!(base.zero_model, bundle.zero_model);
    assert_eq!(base.initial_target, bundle.initial_target);
    assert_eq!(b.parameters, measured.hash());
    assert_eq!(bundle.genesis.parameters, measured.hash());
    assert_ne!(a.parameters, b.parameters);
    assert_ne!(base.genesis.rules, bundle.genesis.rules);
    assert_ne!(base.genesis.initial_state, bundle.genesis.initial_state);
    assert_ne!(base.genesis.hash(), bundle.genesis.hash());

    let verify = |table| {
        verify_founding(
            &bundle,
            &bundle.genesis,
            &bundle.rules,
            bundle.formats(),
            table,
        )
    };
    verify(&measured).unwrap();
    // A substituted InitialWork: the reference, one unit off the measured
    // value, or the tiny table under the same genesis.
    let off = ParameterTable::founding_measured(money, 960_001).unwrap();
    for table in [&reference, &off, &tiny, &mixed, &work_min] {
        assert!(verify(table).is_err());
    }
    // The reference genesis does not verify the measured table either.
    assert!(verify_founding(&base, &base.genesis, &base.rules, base.formats(), &measured).is_err());
    // The tiny model never takes a measured table.
    let pool = pool4(2);
    assert!(
        founding(
            &document,
            raw,
            &measured,
            profile(Profile::NacreTiny, &pool)
        )
        .is_err()
    );
}

fn raw_price(panel: u128, job: u128, service: u128, single: u128) -> SafetyPrice {
    SafetyPrice {
        load: single - job,
        job,
        check: 0,
        panel,
        packed_load: 0,
        service,
    }
}

#[test]
fn post_decay_and_one_over() {
    let table = ParameterTable::founding(SafetyMoney::default()).unwrap();
    let reveal = table.value(6, "RevealBytes").unwrap();
    let unbonded = table.value(6, "UnbondedBudget").unwrap();
    assert_eq!(safety_slot_bytes(reveal), Ok(150_264));

    // Forward arithmetic in raw units: p=100, A=10, V=80, B=120, base=1.
    let p = raw_price(100, 10, 80, 120);
    let maxima = Maxima {
        service: 80,
        job: 120,
    };
    assert_eq!(safety_keep(&p, maxima), Ok(1_073_742_144));
    assert_eq!(safety_budget(1, 0, &p, maxima, 0), Ok(1_073_742_144));
    let one = Exponents::default();
    let slots = safety_envelope(1, reveal, one, None, &p, maxima, 0)
        .unwrap()
        .slots;
    let wide = Maxima {
        service: 80,
        job: 400_000_000,
    };
    assert_eq!(safety_budget(1, 0, &p, wide, 0), Ok(1_200_000_000));
    let envelope = safety_envelope(1, reveal, one, None, &p, wide, 0).unwrap();
    assert_eq!((envelope.live, envelope.slots), (1_200_000_000, slots));
    // A promised bounty can only raise the floor, never slots.
    let promised = safety_envelope(1, reveal, one, None, &p, wide, 1_300_000_000).unwrap();
    assert_eq!((promised.live, promised.slots), (1_300_000_000, slots));

    // Forward sums at equality and one over the landing budget.
    let exact = safety_envelope(1, reveal, one, None, &p, maxima, 0).unwrap();
    assert_eq!(exact.check_forward(&p), Ok(maxima));
    let larger = raw_price(101, 10, 80, 120);
    assert_eq!(
        exact.check_forward(&larger),
        Err(Error::InvalidValue("forward capacity"))
    );
    let more_service = raw_price(100, 10, 81, 120);
    assert!(exact.check_forward(&more_service).is_err());
    // A standalone 3B' under the landing budget, at equality and one over.
    let job_at = raw_price(100, 10, 80, 357_914_048);
    assert_eq!(exact.check_forward(&job_at).unwrap().job, 357_914_048);
    let job_over = raw_price(100, 10, 80, 357_914_049);
    assert!(exact.check_forward(&job_over).is_err());
    // A previously reached larger B is retained.
    let reached = Maxima {
        service: 80,
        job: 357_914_048,
    };
    let room = safety_envelope(1, reveal, one, None, &p, reached, 0).unwrap();
    assert_eq!(room.landing, 1_073_742_144);
    assert_eq!(room.check_forward(&p).unwrap().job, 357_914_048);
    // Regular and total work at equality and one over, with a smaller switch ceiling.
    assert!(exact.check_work(exact.landing, 0, None).is_ok());
    assert!(exact.check_work(exact.landing + 1, 0, None).is_err());
    assert!(
        exact
            .check_work(exact.landing, 0, Some(exact.landing))
            .is_ok()
    );
    assert!(
        exact
            .check_work(exact.landing, 1, Some(exact.landing))
            .is_err()
    );

    // Default production layout: two worst panels, four tails and 4096 positions.
    let zero = nacre_store::Manifest::genesis(Profile::Nacre).unwrap();
    let x = SafetyPrice::of(zero.config(), table.value(6, "CheckLoad").unwrap()).unwrap();
    let m = MigrationWork::posting(&x, &x, 4096).unwrap();
    assert_eq!(m.total(), Ok(285_706_273_789_952));
    let genesis = Maxima::genesis(&x).unwrap();
    let ceilings = SwitchCeilings {
        predecessor: u128::MAX,
        successor: u128::MAX,
    };
    let isolated = |extra: u128, unbonded| {
        let mut work = m;
        work.tail += extra;
        let limits = MigrationLimits {
            unbonded,
            positions: 32_768,
            forward_positions: 32_768,
            ceilings,
        };
        check_migration(work, 1, limits, genesis, &x, &x)
    };
    let gap = unbonded - m.total().unwrap();
    assert!(isolated(gap, unbonded).is_ok());
    assert_eq!(
        isolated(gap + 1, unbonded),
        Err(Error::InvalidValue("migration unbonded budget"))
    );

    // After decay to one unit with that layout and enlarged maxima.
    let parameters = CapacityParameters::from_table(&table);
    let field = nacre_rules::capacity::shortest_editable_field(&zero).unwrap();
    let decayed = check_safety_after_decay(parameters, reveal, &x, genesis, field, 256).unwrap();
    assert_eq!(decayed.slots, 1);
    assert_eq!(decayed.maxima, genesis);
    assert!(check_safety_after_decay(parameters, reveal, &x, genesis, field, 3).is_err());
    let mut narrow = parameters;
    narrow.payload_unit = 75;
    assert!(check_safety_after_decay(narrow, reveal, &x, genesis, field, 256).is_err());
    let bytes = parameters.chunk_limits(Exponents::default()).bytes;
    assert!(check_safety_after_decay(parameters, reveal, &x, genesis, bytes / 2, 256).is_ok());
    assert!(check_safety_after_decay(parameters, reveal, &x, genesis, bytes / 2 + 1, 256).is_err());

    // The zero-bond envelope: positions, raw bytes and production work.
    let at = ZeroBond {
        positions: 32_768,
        raw_bytes: 17_179_869_184,
        work: unbonded,
    };
    assert!(at.check(unbonded).is_ok());
    for over in [
        ZeroBond {
            positions: 32_769,
            ..at
        },
        ZeroBond {
            raw_bytes: 17_179_869_185,
            ..at
        },
        ZeroBond {
            work: unbonded + 1,
            ..at
        },
    ] {
        assert_eq!(
            over.check(unbonded),
            Err(Error::InvalidValue("zero-bond envelope"))
        );
    }

    // Migration: d = 32768 at one position unit fails d+1 even if M fits.
    let small = MigrationWork {
        positions: 1,
        panels: [1, 1],
        tail: 4,
    };
    let wide_open = SwitchCeilings {
        predecessor: u128::MAX,
        successor: u128::MAX,
    };
    let old = raw_price(100, 10, 80, 120);
    let new = raw_price(200, 20, 90, 130);
    let m = small.total().unwrap();
    let open = |unbonded| MigrationLimits {
        unbonded,
        positions: 32_768,
        forward_positions: 32_768,
        ceilings: wide_open,
    };
    assert!(check_migration(small, 32_767, open(m), maxima, &old, &new).is_ok());
    assert_eq!(
        check_migration(small, 32_768, open(m), maxima, &old, &new),
        Err(Error::InvalidValue("migration positions"))
    );
    assert_eq!(
        check_migration(small, 1, open(m - 1), maxima, &old, &new),
        Err(Error::InvalidValue("migration unbonded budget"))
    );
    // Separate forward sums with unequal predecessor and successor ceilings.
    let failure = m + 2 * 100 + 4 * 10 + (1 << 30) + 80;
    let success = m + 2 * 200 + 4 * 20 + (1 << 30) + 90;
    let check = |predecessor, successor| {
        let ceilings = SwitchCeilings {
            predecessor,
            successor,
        };
        let limits = MigrationLimits {
            ceilings,
            ..open(m)
        };
        check_migration(small, 1, limits, maxima, &old, &new)
    };
    assert!(check(success, success).is_ok());
    assert!(check(success - 1, success).is_err());
    assert!(check(success, success - 1).is_err());
    // A cheaper success still needs the failure sum under the predecessor.
    let cheap = raw_price(10, 1, 80, 120);
    let at_failure = SwitchCeilings {
        predecessor: failure,
        successor: 0,
    };
    let cheap_success = m + 2 * 10 + 4 + (1 << 30) + 80;
    let cheap_check = |predecessor, successor| {
        let ceilings = SwitchCeilings {
            predecessor,
            successor,
        };
        let limits = MigrationLimits {
            ceilings,
            ..open(m)
        };
        check_migration(small, 1, limits, maxima, &old, &cheap)
    };
    assert!(cheap_check(at_failure.predecessor, cheap_success).is_ok());
    assert!(cheap_check(failure - 1, cheap_success).is_err());
    assert!(cheap_check(failure, cheap_success - 1).is_err());
}

/// 10 §6: the one-unit `d ≤ 32768` of the mandatory job and the `d+1` forward
/// position under the live limits are separate checks. The review's
/// launch-shaped candidate changes one dense 0 gate projection field at
/// dense 0 width 4,096 and MTP width 42,240: exactly 32,768 replacement
/// positions, accepted at position multiplier 2.
#[test]
fn migration_accepts_the_exact_one_unit_endpoint() {
    const T: u128 = 1_000_000_000_000;
    let milli = |work: u128| (work + T / 2000) / (T / 1000);
    let table = ParameterTable::founding(SafetyMoney::default()).unwrap();
    let mut config = nacre_store::Manifest::genesis(Profile::Nacre)
        .unwrap()
        .config()
        .clone();
    let launch_service = config.service_work().unwrap();
    for (feed_forward, new) in [
        (&mut config.layers[0].feed_forward, 4_096),
        (&mut config.mtp.feed_forward, 42_240),
    ] {
        match feed_forward {
            nacre_model::FeedForward::Dense { width }
            | nacre_model::FeedForward::Moe { width, .. } => *width = new,
        }
    }
    let x = SafetyPrice::of(&config, 0).unwrap();
    let price = x.price().unwrap();
    // M on the actual policy 3 panels with no uncovered tests: the review's
    // 226.751T, split across the two panels beside 32,768 positions.
    let panels = 226_751 * T / 1000 - 32_768 * (1 << 30);
    let work =
        MigrationWork::measured([panels / 2, panels - panels / 2], price, 0, 32_768).unwrap();
    let m = work.total().unwrap();
    assert_eq!(m, 226_751 * T / 1000);
    assert!(m <= table.value(6, "UnbondedBudget").unwrap());
    let maxima = Maxima {
        service: launch_service,
        job: x.single().unwrap(),
    };
    let outcome = m + price.forward(maxima.service, x.service).unwrap();
    assert_eq!(milli(outcome), 633_564);
    let ceilings = SwitchCeilings {
        predecessor: 720 * T,
        successor: 720 * T,
    };
    let limits = MigrationLimits {
        unbonded: table.value(6, "UnbondedBudget").unwrap(),
        positions: 32_768,
        forward_positions: 65_536,
        ceilings,
    };
    // d = 32768 at the one-unit limit, d+1 = 32769 ≤ 65536.
    assert_eq!(
        check_migration(work, 32_768, limits, maxima, &x, &x),
        Ok(())
    );
    assert_eq!(
        check_migration(work, 32_769, limits, maxima, &x, &x),
        Err(Error::InvalidValue("migration positions"))
    );
    // At position multiplier 1 the d+1 forward position no longer fits.
    let one = MigrationLimits {
        forward_positions: 32_768,
        ..limits
    };
    assert_eq!(
        check_migration(work, 32_768, one, maxima, &x, &x),
        Err(Error::InvalidValue("migration positions"))
    );
}
