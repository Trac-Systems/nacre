use std::collections::{BTreeMap, BTreeSet};

use nacre_codec::{Encode, Hash, HashContext, VarU64, h, h_fixture_unchecked};
use nacre_model::{AttentionKind, AttentionShape, Config, ExpertSlot, FeedForward};
use nacre_rules::{
    admission::{
        AdmissionError, CommitmentCore, EditResourceUnits, EnrollmentContext, LandingContext,
        LiveRegistrations, MigrationOutcome, MigrationPreflight, RegistrationCandidate,
        RegistrationLedger, RegistrationParameters, RegistrationStart, ResourceCharge,
        StagingUsage, admit_prefix, check_migration, check_regular_one_unit, enroll_block,
        registration_root,
    },
    capacity::{
        CapacityController, CapacityParameters, Delivery, DeliveryEdit, DeliveryMask,
        DeliveryOperation, DeliveryValues, DeliveryWord, Exponents, FULL_POINTS, ParentDelivery,
        effective_coefficient, forward_reserve, historical_service, score_envelope,
        useful_delivery, work_charge,
    },
    grants::{
        FilingContext, FilingTarget, GrantAuthorization, GrantError, GrantEvent, GrantExposure,
        GrantExposurePoint, GrantParameters, GrantSnapshot, ItemVerdict, MiningGrant, ScoreMode,
        ScoreShape, grant_exposure, grant_setup_quote, lock_score, mining_grant_status,
        prepare_filing, score_mode, usable_bond,
    },
    trials::{
        ExamAttempts, RevealBinding, RevealCore, TRAINING_VERSION, TrainingContext, TrialDraw,
        TrialError, TrialParameters, check_parent_landing, hiding_preimage, registration_order,
    },
};
use nacre_text::{JsonValue, parse_json};

const INPUT: &[u8] = include_bytes!("../../../reference/py/tests/fixtures/shared-rules/rules.json");
const LAUNCH_PANEL: u128 = 131_437_182_843_904;
const LAUNCH_SERVICE: u128 = 16_339_945_549_728;
const UNIT: u128 = 300_000_000_000_000;
const HEAD: &str = "lm_head.weight";

fn array(value: &JsonValue) -> &[JsonValue] {
    value.as_array().unwrap()
}

fn uint(value: &JsonValue) -> u128 {
    value.as_number().unwrap().as_str().parse().unwrap()
}

fn u64_value(value: &JsonValue) -> u64 {
    value.as_u64().unwrap()
}

fn byte(value: &JsonValue) -> u8 {
    u64_value(value).try_into().unwrap()
}

fn hash(value: &JsonValue) -> Hash {
    [byte(value); 32]
}

fn ints<const N: usize>(value: &[JsonValue]) -> [u128; N] {
    let value: &[JsonValue; N] = value.try_into().unwrap();
    value.each_ref().map(uint)
}

fn exponents(value: &[JsonValue]) -> Exponents {
    let [score, data, positions, registration] = ints::<4>(value).map(|n| n.try_into().unwrap());
    Exponents {
        score,
        data,
        positions,
        registration,
    }
}

fn parent(value: &JsonValue) -> ParentDelivery {
    let [panel, service, coefficients] = ints(array(value));
    ParentDelivery {
        panel,
        service,
        coefficients,
        test: 0,
        job: 0,
    }
}

fn delivery(value: &JsonValue) -> Delivery {
    let [
        score_work,
        bytes,
        positions,
        registrations,
        productive_destinations,
    ] = ints(array(value));
    Delivery {
        score_work,
        bytes,
        positions,
        registrations,
        productive_destinations,
        ..Delivery::default()
    }
}

fn numbers<T: ToString>(values: impl IntoIterator<Item = T>) -> Vec<String> {
    values.into_iter().map(|value| value.to_string()).collect()
}

fn verdict(value: &str) -> Vec<String> {
    vec![value.into()]
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut result = String::new();
    for byte in bytes {
        write!(result, "{byte:02x}").unwrap();
    }
    result
}

#[test]
fn shared_python_outputs() {
    let file = parse_json(INPUT).unwrap();
    for row in array(&file) {
        let rule = row["rule"].as_str().unwrap();
        let inputs = array(&row["inputs"]);
        let expected = array(&row["outputs"])
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect::<Vec<_>>();
        assert_eq!(
            reproduce(rule, inputs),
            expected,
            "{}",
            row["name"].as_str().unwrap()
        );
    }
}

fn reproduce(rule: &str, a: &[JsonValue]) -> Vec<String> {
    let p = CapacityParameters::default();
    match rule {
        "points" | "thresholds" => {
            let points = p
                .points(parent(&a[0]), delivery(&a[2]), exponents(array(&a[1])))
                .unwrap();
            if rule == "points" {
                numbers(points)
            } else {
                numbers(points[1..3].iter().flat_map(|&points| {
                    [8, 4].map(|threshold| (threshold * FULL_POINTS).div_ceil(points))
                }))
            }
        }
        "rounding" => {
            let custom = CapacityParameters {
                payload_unit: uint(&a[0]),
                ..p
            };
            let parent = launch_delivery();
            let third = custom
                .points(
                    parent,
                    Delivery {
                        bytes: uint(&a[1]),
                        ..Delivery::default()
                    },
                    Exponents::default(),
                )
                .unwrap()[1];
            let charge = Delivery {
                bytes: uint(&a[2]),
                positions: uint(&a[2]),
                ..Delivery::default()
            };
            let points = custom.points(parent, charge, Exponents::default()).unwrap();
            let smallest = custom
                .points(
                    parent,
                    charge,
                    Exponents {
                        data: u64_value(&a[3]),
                        ..Exponents::default()
                    },
                )
                .unwrap()[1];
            numbers([
                third,
                third * 3,
                points[0],
                points[1],
                points[2],
                points[3],
                smallest,
            ])
        }
        "decay" => decay(a),
        "undo" => undo_delivery(a),
        "controller" => controller(a),
        "score" => {
            let parent = parent(&a[0]);
            let live = exponents(array(&a[1]));
            let frozen = exponents(array(&a[2]));
            let envelope = score_envelope(
                p.score_unit,
                live,
                live.landing(frozen),
                parent.panel,
                parent.service,
                uint(&a[3]),
            )
            .unwrap();
            let terms = p.score_delivery_terms(live, parent).unwrap();
            let score = p
                .points(
                    parent,
                    Delivery {
                        score_work: uint(&a[4]),
                        ..Delivery::default()
                    },
                    live,
                )
                .unwrap()[0];
            vec![
                envelope.slots.to_string(),
                envelope.landing.to_string(),
                envelope.live.to_string(),
                terms.recovery.to_string(),
                terms.denominator.charge_limit().to_string(),
                score.to_string(),
            ]
        }
        "wire_limits" => {
            let limits = p.wire_limits(exponents(array(&a[0])), array(&a[1]).iter().map(u64_value));
            numbers([limits.body, limits.block])
        }
        "packing" => {
            let config = packing_layout(byte(&a[0]));
            let e = u64_value(&a[1]);
            let n = usize::try_from(u64_value(&a[2])).unwrap();
            let live = Exponents {
                score: e,
                data: e,
                positions: e,
                registration: e,
            };
            let panel = config.worst_panel_work().unwrap();
            let service = config.service_work().unwrap();
            let envelope = score_envelope(p.score_unit, live, live, panel, service, 0).unwrap();
            let work = work_charge(
                &vec![panel; 1 + n],
                config.layout_stats().unwrap().chunk_references,
            )
            .unwrap();
            numbers([
                panel,
                service,
                u128::from(envelope.slots),
                envelope.live,
                work,
            ])
        }
        "work" => {
            let panels: Vec<_> = array(&a[0]).iter().map(uint).collect();
            let service = uint(&a[2]);
            numbers([
                work_charge(&panels, uint(&a[1])).unwrap(),
                forward_reserve(*panels.last().unwrap(), service, service).unwrap(),
            ])
        }
        "edit_limits" => {
            let charge = EditResourceUnits::default().limits(p, exponents(a), 0);
            numbers([
                charge.payload_bytes,
                charge.operations,
                charge.uses,
                charge.declaration_bytes,
                charge.cells,
                charge.values,
                charge.rank,
                charge.products,
                charge.structural_cells,
                charge.positions,
                charge.chunk_bytes,
            ])
        }
        "migration" => migration(a),
        "full" => {
            let charge = ResourceCharge {
                rank: uint(&a[2]),
                work: uint(&a[1]),
                ..ResourceCharge::default()
            };
            let shape = ScoreShape {
                comparisons: u64_value(&a[0]) / 1544,
                full_check_work: charge.work,
                within_one_unit: check_regular_one_unit(
                    EditResourceUnits::default(),
                    p,
                    UNIT,
                    charge,
                    a[3].as_bool().unwrap(),
                )
                .is_ok(),
            };
            verdict(
                match score_mode(GrantParameters::default(), shape, 0, false, 0, 0) {
                    Ok(ScoreMode::Rowless) => "rowless",
                    Ok(ScoreMode::FullCheck) => "full",
                    _ => "reject",
                },
            )
        }
        "schedule" => {
            let [start, reset, register_blocks] = ints::<3>(a).map(|n| n.try_into().unwrap());
            let rules = TrialParameters {
                register_blocks,
                ..TrialParameters::default()
            };
            let Ok(t) = rules.opening(start) else {
                return verdict("reject");
            };
            let landing_start = rules.due(t.landing, reset).unwrap().unwrap().start;
            numbers([
                start - 1,
                rules.trial_number(t, reset).unwrap(),
                t.close,
                t.draw_input,
                t.buried,
                t.first_use,
                t.landing,
                landing_start,
            ])
        }
        "parent" => {
            let start = u64_value(&a[0]);
            let position = usize::from(byte(&a[1]));
            let expected = (!a[3].is_null()).then(|| hash(&a[3]));
            verdict(
                match check_parent_landing(
                    TrialParameters::default().opening(start).unwrap(),
                    position,
                    hash(&a[2]),
                    u64_value(&a[4]),
                    expected,
                ) {
                    Ok(()) => "ok",
                    Err(TrialError::ParentResult) => "parent-result",
                    Err(TrialError::ParentPosition) => "parent position",
                    Err(TrialError::StaleStructure) => "stale structural anchor",
                    other => panic!("unexpected parent decision {other:?}"),
                },
            )
        }
        "fee" => {
            let start = u64_value(&a[0]);
            let rules = TrialParameters::default();
            let trial = rules
                .trial_number(rules.opening(start).unwrap(), u64_value(&a[1]))
                .unwrap();
            let context = TrainingContext {
                net: (1, 0),
                anchor: [0; 32],
                start,
                trial,
            };
            let (fee, bits) = RegistrationParameters::default()
                .terms(context, uint(&a[2]), a[3].as_bool().unwrap())
                .unwrap();
            numbers([fee, u128::from(bits), 17 * fee, 18 * fee])
        }
        "exam" => {
            let mut attempts = ExamAttempts::default();
            let mut out = Vec::new();
            for action in a {
                let action = array(action);
                match attempts.include(byte(&action[0]), u64_value(&action[1]), 4, 32768, 131072) {
                    Ok(next) => {
                        attempts = next;
                        out.extend(numbers([next.seals, next.opens, next.opening_bytes]));
                    }
                    Err(TrialError::ExamAttempts) => out.push("reject".into()),
                    other => panic!("unexpected attempt decision {other:?}"),
                }
            }
            out
        }
        "grant_quote" => {
            let quote = grant_setup_quote(a[0].as_bool().unwrap(), uint(&a[1])).unwrap();
            let total = 10_000_200_000 + quote.deposit + quote.units;
            numbers([
                quote.signed_bytes,
                quote.units,
                quote.deposit,
                total,
                10_002_800_000 - total,
                total - 10_002_700_000,
            ])
        }
        "liability" => {
            let rules = GrantParameters::default();
            let height = u64_value(&a[2]);
            let bond = rules.required(uint(&a[0]), uint(&a[1])).unwrap();
            let (reporter, burn) = rules.split_loss(bond).unwrap();
            let due = rules.grant_return(height).unwrap();
            numbers([
                bond,
                reporter,
                burn,
                u128::from(due - 1),
                u128::from(due),
                u128::from(rules.award_unlock(height).unwrap()),
            ])
        }
        "usable_bond" => {
            let snapshot = |value: &JsonValue| {
                (!value.is_null()).then(|| {
                    backing(MiningGrant {
                        free: uint(value),
                        ..fixture_grant(1_000_000)
                    })
                })
            };
            let authorization = GrantAuthorization {
                grant_id: hash(&a[2]),
                ..AUTH
            };
            numbers([
                usable_bond(1_000_000, snapshot(&a[0]), snapshot(&a[1]), authorization)
                    .unwrap_or(0),
            ])
        }
        "continuous_locks" => continuous_locks(a),
        "filing" => filing(a),
        "grant_status" => {
            let historical = grant_history(u64_value(&a[0]), u64_value(&a[1]), 0, 509).unwrap();
            let current = MiningGrant {
                id: hash(&a[3]),
                ..fixture_grant(2_000_000)
            };
            let status =
                mining_grant_status(Some(hash(&a[2])), Some(current), 0, &[historical]).unwrap();
            let closed = status.last_closed.unwrap();
            vec![
                hex(&status.configured.unwrap()),
                hex(&status.current.unwrap()),
                status.limit.to_string(),
                status.free.to_string(),
                status.locked.to_string(),
                status.lost.to_string(),
                status.remaining_risk.to_string(),
                status.usable_bond.to_string(),
                hex(&closed.id),
                closed.closed.unwrap().to_string(),
                closed.pinned.to_string(),
                closed.rollback_risk.to_string(),
            ]
        }
        "exposure" => exposure(a),
        "low_rank" => {
            let [m, n, k] = ints(a);
            let cells = m * n;
            numbers([
                cells,
                cells / 65536,
                cells * k,
                (m + n) * k,
                4 * ((m + n) * k + 1),
            ])
        }
        "path_costs" => {
            let [k, seconds, blocks, finality, fee, uses] = ints(a);
            let opportunities = 86400 / seconds;
            let attempts = 1 + (16 * 8 + 4) * k;
            numbers([
                attempts,
                attempts * fee,
                opportunities * k,
                blocks * k,
                opportunities / blocks,
                opportunities - blocks + 1,
                opportunities - blocks,
                blocks + finality,
                17 * fee,
                18 * fee,
                18 * (1000 + 100 * uses),
            ])
        }
        "ceiling" => {
            let multiplier = u64_value(&a[0]);
            let e = u64::from(multiplier.ilog2());
            let cap = Exponents {
                score: e,
                data: e,
                positions: e,
                registration: e,
            };
            let limits = p.wire_limits(cap, [e, e]);
            let envelope =
                score_envelope(p.score_unit, cap, cap, LAUNCH_PANEL, LAUNCH_SERVICE, 0).unwrap();
            numbers([
                u128::from(8 * multiplier),
                limits.body >> 20,
                limits.payload >> 30,
                1544 * u128::from(envelope.slots),
            ])
        }
        "rows" => {
            let [comparisons, per_count, per_bytes] = ints::<3>(a).map(|value| value as u64);
            let count = comparisons * per_count;
            numbers([
                count,
                comparisons * per_bytes + VarU64(count).encode_to_vec().len() as u64,
            ])
        }
        "sample" => sample(a),
        "delay" => {
            let [segments, steps, tiny] = ints::<3>(a).map(|value| value as u64);
            numbers([
                segments * steps,
                2 + VarU64(segments).encode_to_vec().len() as u64 + 32 * segments,
                2 + VarU64(tiny).encode_to_vec().len() as u64 + 32 * tiny,
            ])
        }
        "edit_representation" => edit_representation(byte(&a[0])),
        "history_prices" => {
            let prices: Vec<_> = array(&a[1]).iter().map(uint).collect();
            match historical_service(u64_value(&a[0]), &prices) {
                Ok(price) => numbers([price]),
                Err(_) => verdict("pending"),
            }
        }
        "registration_window" => {
            let [height, transition, register_blocks] = ints::<3>(a).map(|n| n as u64);
            let rules = TrialParameters {
                register_blocks,
                ..TrialParameters::default()
            };
            numbers(
                rules
                    .registering_starts(height, transition)
                    .unwrap()
                    .into_iter()
                    .flatten(),
            )
        }
        "aggregate" => {
            let limits = ResourceCharge {
                cells: uint(&a[0]),
                positions: uint(&a[1]),
                uses: uint(&a[2]),
                ..ResourceCharge::default()
            };
            let check = array(&a[3])
                .iter()
                .try_fold(ResourceCharge::default(), |total, charge| {
                    let [cells, positions, uses] = ints(array(charge));
                    total.combine(
                        ResourceCharge {
                            cells,
                            positions,
                            uses,
                            ..ResourceCharge::default()
                        },
                        limits,
                    )
                });
            match check {
                Ok(total) => numbers([total.cells, total.positions, total.uses]),
                Err(_) => verdict("reject"),
            }
        }
        "copy_limits" => copy_limits(a),
        "fragmentation" => {
            let [destinations, fields, rows, columns] = ints(a);
            let data = 4 * fields * rows * columns;
            let delivery = Delivery {
                bytes: data,
                positions: fields,
                registrations: 1,
                productive_destinations: destinations,
                ..Delivery::default()
            };
            let points = p
                .points(
                    launch_delivery(),
                    delivery,
                    Exponents {
                        score: 4,
                        data: 3,
                        positions: 1,
                        registration: 0,
                    },
                )
                .unwrap()[3];
            let context = TrainingContext {
                net: (1, 0),
                anchor: [0; 32],
                start: 101,
                trial: 0,
            };
            let (fee, _) = RegistrationParameters::default()
                .terms(context, destinations, false)
                .unwrap();
            numbers([
                data,
                fields,
                u128::from(points),
                8 * u128::from(points),
                fee,
            ])
        }
        "growth" => {
            let [before, after, service, positions, small, large] = ints(a);
            let work = work_charge(&[before, after], positions).unwrap();
            let reserve = forward_reserve(after, service, service).unwrap();
            vec![
                work.to_string(),
                reserve.to_string(),
                (reserve - small * p.score_unit).to_string(),
                (reserve <= large * p.score_unit).to_string(),
            ]
        }
        "tail" => {
            let parent = nacre_rewards::MonetaryState {
                supply: uint(&a[1]),
                epoch_supply: uint(&a[1]),
                tail: u8::from(a[2].as_bool().unwrap()),
            };
            let (gross, epoch, flag) = nacre_rewards::reward(u64_value(&a[0]), parent).unwrap();
            numbers([
                gross,
                epoch,
                u128::from(flag),
                GrantParameters::default().required(gross, 0).unwrap(),
            ])
        }
        "split" => {
            let gains: Vec<_> = array(&a[1]).iter().map(u64_value).collect();
            numbers(nacre_rewards::split_reward(uint(&a[0]), &gains, gains.iter().sum()).unwrap())
        }
        "conservation" => {
            let [previous, short, long, first, second, tips] = ints(a);
            let producer = 100000 + first / 8;
            let author = first - first / 8;
            let issued = 100000 + first;
            let after_first = nacre_rewards::closing_supply(previous * 100000, 0, issued).unwrap();
            let after_second =
                nacre_rewards::closing_supply(after_first, 0, second + 100000).unwrap();
            numbers([
                producer,
                author,
                issued,
                after_first,
                after_second,
                (previous + 2) * 100000,
                short * 100000,
                long * 100000,
                100000 + 5_000_000_000 / 8 + tips,
                100000 + tips,
            ])
        }
        "opening" => opening(a),
        "big_layout" => {
            let [layers, before, after, h, width, old, fields, manifest, ops] = ints(a);
            let slots = layers * (after - before);
            let words_per_slot = 3 * h * width + h + 1;
            let child = old + slots * words_per_slot;
            let mut out = numbers([
                slots,
                words_per_slot,
                child,
                child + old,
                child * 16384 + manifest * 4096,
                fields + layers,
            ]);
            let limits = EditResourceUnits::default().limits(
                p,
                Exponents {
                    registration: 3,
                    ..Exponents::default()
                },
                0,
            );
            out.push((ops <= limits.operations).to_string());
            out
        }
        "widened_layout" => {
            let mut config = Config::nacre();
            let FeedForward::Moe { width, .. } = &mut config.mtp.feed_forward else {
                unreachable!()
            };
            *width = uint(&a[0]) as usize;
            let stats = config.layout_stats().unwrap();
            numbers([
                stats.parameters,
                stats.tensors,
                stats.chunk_references,
                stats.encoded_bytes,
                config.worst_panel_work().unwrap(),
                config.service_work().unwrap(),
            ])
        }
        "enrollment" => enrollment(a),
        "codec" => codec(a),
        "activity" => activity(a),
        "delivery" => measured_delivery(a),
        _ => panic!("unhandled shared rule {rule}"),
    }
}

fn launch_delivery() -> ParentDelivery {
    ParentDelivery {
        panel: LAUNCH_PANEL,
        service: LAUNCH_SERVICE,
        coefficients: 197_897_824,
        test: 0,
        job: 0,
    }
}

fn decay(a: &[JsonValue]) -> Vec<String> {
    let parent = launch_delivery();
    let priming = u64_value(&a[0]) * 144;
    let end = u64_value(&a[1]);
    let checkpoints = array(&a[2]).iter().map(u64_value).collect::<Vec<_>>();
    let mut controller = CapacityController::new(CapacityParameters::default()).unwrap();
    let full = Delivery {
        score_work: 1 << 64,
        bytes: 1 << 64,
        positions: 1 << 64,
        registrations: 1 << 64,
        productive_destinations: 1 << 64,
        ..Delivery::default()
    };
    let mut out = Vec::new();
    for h in 1..=priming + 24 + end {
        let observation = if h <= priming && (h - 1) % 144 < 8 {
            full
        } else {
            Delivery::default()
        };
        let _ = controller.check_height(parent, h, observation).unwrap();
        if h > priming + 24 && checkpoints.contains(&(h - priming - 24)) {
            let e = controller.exponents();
            out.extend(numbers([e.score, e.data, e.positions, e.registration]));
        }
    }
    out
}

fn undo_delivery(a: &[JsonValue]) -> Vec<String> {
    let parent = launch_delivery();
    let replace_at = u64_value(&a[0]);
    let end = u64_value(&a[1]);
    let heights: BTreeSet<_> = array(&a[2]).iter().map(u64_value).collect();
    let observe = |h| Delivery {
        positions: if heights.contains(&h) { 32768 } else { 0 },
        ..Delivery::default()
    };
    let mut controller = CapacityController::new(CapacityParameters::default()).unwrap();
    let mut journals = Vec::new();
    for h in 1..=end {
        let undo = controller.check_height(parent, h, observe(h)).unwrap();
        if h >= replace_at {
            journals.push(undo);
        }
    }
    let original = controller.exponents().positions;
    for undo in journals.into_iter().rev() {
        controller.undo(undo).unwrap();
    }
    for h in replace_at..=end {
        let observation = if h == replace_at {
            Delivery::default()
        } else {
            observe(h)
        };
        let _ = controller.check_height(parent, h, observation).unwrap();
    }
    numbers([original, controller.exponents().positions])
}

fn sample(a: &[JsonValue]) -> Vec<String> {
    let config = Config::nacre();
    let cost = nacre_scorer::cost::WorkCost::new(&config).unwrap();
    let quotas = ints::<4>(array(&a[0])).map(|n| n.div_ceil(uint(&a[2])) as u64);
    let prefix = ints::<4>(array(&a[1])).map(|length| cost.prefix(length as usize).unwrap());
    let packed = nacre_scorer::cost::packed_bytes(&config).unwrap();
    let pair = 2 * cost.check_endpoint(quotas, packed, uint(&a[3])).unwrap();
    let body = array(&a[5]).iter().map(uint).sum::<u128>();
    let package = body + uint(&a[6]);
    numbers(quotas.map(u128::from).into_iter().chain(prefix).chain([
        packed,
        pair,
        pair * uint(&a[4]),
        body,
        package,
        package.div_ceil(1 << 20),
        package + 591,
        package + 3997,
    ]))
}

fn edit_representation(profile: u8) -> Vec<String> {
    use nacre_store::{Region, Span};

    let config = packing_layout(profile);
    let (mut count, mut declaration, mut payload) = (0u64, 0u128, 0u128);
    for tensor in config.tensor_table().unwrap() {
        let router = tensor.name.contains(".mlp.gate.");
        let regions = if router { tensor.shape[0] as u64 } else { 1 };
        let cells = tensor.count / u128::from(regions);
        let slot = (router || tensor.name.contains(".mlp.experts.")).then_some(0);
        let region = Region {
            tensor_id: 0,
            slot,
            axes: vec![Span { lo: 0, hi: 1 }; tensor.shape.len()],
        };
        let bytes = region.encode().unwrap().len() as u128;
        count += regions;
        declaration += u128::from(regions) * (9 + bytes);
        payload += u128::from(regions)
            * (1 + bytes + VarU64(cells as u64).encode_to_vec().len() as u128 + 4 * cells);
    }
    let framing = VarU64(count).encode_to_vec().len() as u128;
    numbers([
        u128::from(count),
        12 + framing + declaration,
        51 + framing + payload,
    ])
}

fn copy_limits(a: &[JsonValue]) -> Vec<String> {
    use nacre_store::{Region, Span};

    let [tensors, rows, columns, first, routed, group] = ints(a);
    let ops = tensors * rows * columns;
    let uses = 2 * ops;
    let mut region = Region {
        tensor_id: 0,
        slot: None,
        axes: vec![Span { lo: 0, hi: 1 }; 3],
    };
    let convolution = 9 + region.encode().unwrap().len() as u128;
    region.axes.pop();
    region.slot = Some(0);
    let expert = 9 + region.encode().unwrap().len() as u128;
    let declaration = 12 + VarU64(uses as u64).encode_to_vec().len() as u128 + convolution * uses;
    let first_record = 3626 + 15 + 2 * convolution * first;
    let last_record = 3626 + 15 + 2 * convolution * (first - 1) + 2 * expert * routed + convolution;
    let total = 1 + 3 * first_record + last_record;
    assert_eq!(total, group);
    numbers([
        ops,
        uses,
        declaration,
        tensors * 2,
        first_record,
        first_record,
        first_record,
        last_record,
        total,
    ])
}

fn controller(a: &[JsonValue]) -> Vec<String> {
    let parent = parent(&a[0]);
    let runs = array(&a[2]);
    let checkpoints = array(&a[3]).iter().map(u64_value).collect::<Vec<_>>();
    let mut controller = CapacityController::new(CapacityParameters::default()).unwrap();
    let mut out = Vec::new();
    for height in 1..=u64_value(&a[1]) {
        let observed = runs
            .iter()
            .map(array)
            .find(|run| (u64_value(&run[0])..=u64_value(&run[1])).contains(&height))
            .map_or_else(Delivery::default, |run| delivery(&run[2]));
        let _ = controller.check_height(parent, height, observed).unwrap();
        if checkpoints.contains(&height) {
            let e = controller.exponents();
            out.extend(numbers([e.score, e.data, e.positions, e.registration]));
        }
    }
    out
}

fn packing_layout(profile: u8) -> Config {
    let mut config = Config::nacre();
    let (h, n, d, f, e, linear, sparse) = match profile {
        0 => return config,
        1 => (
            2048,
            45,
            6144,
            896,
            32,
            (32, 128),
            (16, 256, 256, 768, 512, 8, 128),
        ),
        2 => (
            4096,
            45,
            12288,
            2048,
            288,
            (64, 128),
            (64, 256, 256, 1536, 512, 32, 128),
        ),
        _ => panic!("unknown packing profile"),
    };
    (config.h, config.n) = (h, n);
    config.layers = (0..n)
        .map(|layer| {
            let mut block = config.initial_layer(layer);
            block.shape = match block.attention {
                AttentionKind::Linear => AttentionShape::Linear {
                    b: linear.0,
                    c: linear.1,
                },
                AttentionKind::Sparse => {
                    let (a, u, w, q, k, j, i) = sparse;
                    AttentionShape::Sparse {
                        a,
                        u,
                        w,
                        q,
                        k,
                        j,
                        i,
                    }
                }
            };
            block.feed_forward = if layer < config.z {
                FeedForward::Dense { width: d }
            } else {
                FeedForward::Moe {
                    width: f,
                    slots: (0..e).map(|id| ExpertSlot { id, enabled: true }).collect(),
                }
            };
            block
        })
        .collect();
    config.mtp = config.layers[3].clone();
    config
}

fn migration(a: &[JsonValue]) -> Vec<String> {
    let staging = (!a[0].is_null()).then(|| {
        let [bytes, objects, parts] = ints(array(&a[0]));
        StagingUsage {
            bytes,
            objects,
            parts,
        }
    });
    let [positions, field_bytes] = ints(array(&a[1]));
    let [success_panel, success_service] = ints(array(&a[3]));
    let e = u64_value(&a[4]);
    let budgets = array(&a[5]);
    let effective = Exponents {
        score: e,
        data: e,
        positions: e,
        registration: e,
    };
    let outcome = |worst_panel, service, budget| MigrationOutcome {
        worst_panel,
        service,
        shortest_field: 12,
        framing_fits: true,
        effective,
        budget,
    };
    let checks = MigrationPreflight {
        staging,
        staging_limits: StagingUsage {
            bytes: 8 << 30,
            objects: 2_000_000,
            parts: 2_100_000,
        },
        positions,
        field_bytes,
        pair: ints(array(&a[2])),
        outcomes: [
            outcome(LAUNCH_PANEL, LAUNCH_SERVICE, uint(&budgets[0])),
            outcome(success_panel, success_service, uint(&budgets[1])),
        ],
        historical_service: LAUNCH_SERVICE,
        unbonded_work: UNIT,
    };
    match check_migration(CapacityParameters::default(), checks) {
        Ok(charge) => numbers([charge.work, charge.reserves[0], charge.reserves[1]]),
        Err(nacre_rules::admission::AdmissionError::Trial(TrialError::Pending)) => {
            verdict("pending")
        }
        Err(_) => verdict("reject"),
    }
}

const AUTH: GrantAuthorization<'static> = GrantAuthorization {
    producer: [1; 32],
    grant_id: [9; 32],
    verified_key: &[0; 1985],
};

fn fixture_grant(limit: u128) -> MiningGrant<'static> {
    MiningGrant::open(
        AUTH.producer,
        AUTH.grant_id,
        0,
        AUTH.verified_key,
        limit,
        0,
        limit,
    )
    .unwrap()
    .0
}

fn backing(grant: MiningGrant<'_>) -> GrantSnapshot<'_> {
    GrantSnapshot {
        grant,
        owner_epoch: 0,
    }
}

fn continuous_locks(a: &[JsonValue]) -> Vec<String> {
    let rules = GrantParameters::default();
    let mut grant = fixture_grant(uint(&a[0]));
    let start = u64_value(&a[1]);
    let amount = rules.required(5_000_000_000, 0).unwrap();
    let mut events = std::collections::VecDeque::<GrantEvent>::new();
    let mut out = Vec::new();
    for height in start..start + u64_value(&a[2]) {
        let parent = backing(grant);
        if let Some(event) = events.pop_front_if(|event| event.due == height) {
            grant = grant.return_lock(height, event).unwrap();
        }
        match lock_score(
            rules,
            height,
            Some(parent),
            Some(backing(grant)),
            AUTH,
            ScoreMode::Backed { amount },
        ) {
            Ok((locked, event)) => {
                grant = locked;
                out.extend(numbers([grant.free, grant.locked, u128::from(event.due)]));
                events.push_back(event);
            }
            Err(_) => out.push("reject".into()),
        }
    }
    out
}

fn filing(a: &[JsonValue]) -> Vec<String> {
    let rules = GrantParameters::default();
    let tips = uint(&a[1]);
    let reward = 5_000_000_000;
    let context = FilingContext {
        height: 509,
        net: (1, 0),
        parent: [11; 32],
    };
    let grant = Some(backing(fixture_grant(20_000_400_044)));
    let target = FilingTarget {
        context,
        authorization: AUTH,
        bond: rules.required(reward, tips).unwrap(),
        reward,
        tips,
    };
    let replacement = FilingContext {
        height: context.height + u64_value(&a[2]),
        ..context
    };
    let Ok(prepared) = prepare_filing(rules, replacement, target, grant, grant, 100000) else {
        return verdict("reject");
    };
    let result = prepared.settle(if a[0].as_bool().unwrap() {
        ItemVerdict::Mismatch
    } else {
        ItemVerdict::Equal
    });
    vec![
        result.grant.free.to_string(),
        result.reporter_credit.to_string(),
        result
            .reporter_unlock
            .map_or_else(|| "None".into(), |h| h.to_string()),
        result.principal_burn.to_string(),
        result.deposit_return.to_string(),
        result.deposit_burn.to_string(),
    ]
}

fn exposure(a: &[JsonValue]) -> Vec<String> {
    match grant_history(
        u64_value(&a[0]),
        u64_value(&a[1]),
        u64_value(&a[2]),
        a[3].as_i64().unwrap(),
    ) {
        Ok(result) => vec![
            result.limit.to_string(),
            result.lost.to_string(),
            result
                .closed
                .map_or_else(|| "None".into(), |h| h.to_string()),
            result.returned.to_string(),
            result.pinned.to_string(),
            result.rollback_risk.to_string(),
        ],
        Err(GrantError::Pending) => verdict("pending"),
        other => panic!("unexpected exposure result {other:?}"),
    }
}

fn grant_history(
    at: u64,
    pin: u64,
    collect_at: u64,
    closed: i64,
) -> Result<GrantExposure, GrantError> {
    let (end, close) = if closed < 0 {
        (at - 1, 0)
    } else {
        (at, closed as u64)
    };
    let mut remaining = 2_000_000;
    let history = (1..=end).map(|height| {
        let collected = if height == 100 || height == collect_at {
            1_000_000
        } else {
            0
        };
        remaining -= collected;
        GrantExposurePoint {
            height,
            remaining: (close == 0 || height < close).then_some(remaining),
            collected,
            returned: (height == close).then_some(remaining),
        }
    });
    grant_exposure([9; 32], 2_000_000, 1, at, pin, history)
}

#[derive(Clone, Default)]
struct FixtureLedger(BTreeMap<Hash, u128>);

impl RegistrationLedger for FixtureLedger {
    fn try_burn(
        &mut self,
        candidate: &RegistrationCandidate<'_>,
        fee: u128,
    ) -> Result<bool, AdmissionError> {
        if fee == 0 {
            return Ok(true);
        }
        let payer = self.0.entry(candidate.core.payer).or_default();
        if let Some(after) = payer.checked_sub(fee) {
            *payer = after;
            return Ok(true);
        }
        Ok(false)
    }
}

fn enrollment(a: &[JsonValue]) -> Vec<String> {
    let rules = TrialParameters {
        register_blocks: a.get(3).map_or(2, u64_value),
        ..TrialParameters::default()
    };
    let terms = RegistrationParameters {
        stamp_bits: 0,
        structure_bits: 0,
        free_bits: 0,
        ..RegistrationParameters::default()
    };
    let head = Config::nacre()
        .tensor_table()
        .unwrap()
        .iter()
        .position(|t| t.name == HEAD)
        .unwrap() as u64;
    let mut contexts = BTreeMap::new();
    let specs: Vec<_> = array(&a[0]).iter().map(array).collect();
    let declarations: Vec<_> = specs
        .iter()
        .map(|spec| {
            let start = u64_value(&spec[0]);
            let col = u64_value(&spec[5]) as u32;
            write_declaration(start - 1, head, (0, 1), (col, col + 1))
        })
        .collect();
    let records: Vec<_> = specs
        .iter()
        .zip(&declarations)
        .map(|(spec, decl)| {
            let start = u64_value(&spec[0]);
            let heights = rules.opening(start).unwrap();
            let trial = rules
                .trial_number(heights, if start >= 101 { 100 } else { 0 })
                .unwrap();
            let context = TrainingContext {
                net: (4, 0),
                anchor: [1; 32],
                start,
                trial,
            };
            contexts.insert(
                start,
                RegistrationStart {
                    context,
                    heights,
                    frozen: Exponents::default(),
                },
            );
            let author = hash(&spec[1]);
            let sponsored = !spec[2].is_null();
            let core = CommitmentCore {
                context,
                rules: [2; 32],
                pool: [3; 32],
                author,
                payer: if sponsored { hash(&spec[2]) } else { author },
                hidden: hash(&spec[3]),
                bounty: None,
                expected: (!spec[4].is_null()).then(|| hash(&spec[4])),
                declaration: decl,
                fee: terms.terms(context, 1, false).unwrap().0,
                stamp: 0,
            };
            let mut wire = core.wire();
            wire.extend([1, byte(&spec[6]), u8::from(sponsored)]);
            if sponsored {
                wire.extend([1, b's']);
            }
            let id = h(HashContext::Commit, &wire);
            (core, wire, id)
        })
        .collect();
    let mut ledger = FixtureLedger(
        array(&a[1])
            .iter()
            .map(|fund| {
                let fund = array(fund);
                (hash(&fund[0]), uint(&fund[1]))
            })
            .collect(),
    );
    let mut live = LiveRegistrations::default();
    let mut saved = BTreeMap::new();
    let mut out = Vec::new();
    for action in array(&a[2]).iter().map(array) {
        let height = u64_value(&action[1]);
        let indexes = || {
            array(&action[2])
                .iter()
                .map(|value| usize::from(byte(value)))
        };
        let ids = || indexes().map(|index| records[index].2);
        match action[0].as_str().unwrap() {
            "save" => {
                saved.insert(height, (live.clone(), ledger.clone()));
            }
            "restore" => (live, ledger) = saved[&height].clone(),
            "enroll" => {
                let mut body: Vec<_> = indexes()
                    .map(|i| {
                        let (core, wire, _) = &records[i];
                        RegistrationCandidate {
                            signed: wire,
                            core: *core,
                            uses: 1,
                            structural: false,
                        }
                    })
                    .collect();
                body.sort_by_key(|candidate| candidate.signed);
                let context = EnrollmentContext {
                    height,
                    last_transition: 0,
                    starts: &contexts,
                };
                match enroll_block(terms, context, &body, &live, &ledger, |_, _| Ok(true)) {
                    Ok(result) => {
                        live = result.live;
                        ledger = result.ledger;
                        out.extend(numbers([result.burned, result.registered.len() as u128]));
                        out.extend(result.registered.iter().map(|entry| hex(&entry.id)));
                    }
                    Err(_) => out.push("framing".into()),
                }
            }
            "finish" => {
                let transition = action.get(3).and_then(JsonValue::as_bool).unwrap_or(false);
                let mut expired =
                    live.finish_height(height, transition, &ids().collect::<BTreeSet<_>>());
                expired.sort_unstable();
                out.push(expired.len().to_string());
                out.extend(expired.iter().map(|id| hex(id)));
            }
            "select" => {
                let start = contexts[&height];
                let seed = [99; 32];
                let mut selected: Vec<_> = ids().collect();
                if action[4].as_bool().unwrap() && selected.iter().all(|id| live.get(id).is_some())
                {
                    selected.sort_by_key(|id| {
                        let entry = live.get(id).unwrap();
                        (
                            entry.height,
                            registration_order(start.context, seed, entry.core_id),
                            entry.core_id,
                        )
                    });
                }
                let context = LandingContext {
                    height: start.heights.landing,
                    start,
                    seed,
                    parent_model: hash(&action[3]),
                    last_structure: 0,
                    slots: 9,
                    limits: ResourceCharge {
                        uses: 131072,
                        ..ResourceCharge::default()
                    },
                    through: None,
                };
                let result = admit_prefix(
                    terms,
                    &context,
                    &live,
                    &selected,
                    |entry, _| {
                        let index = records
                            .iter()
                            .position(|record| record.2 == entry.id)
                            .unwrap();
                        Ok((
                            u64_value(&specs[index][5]),
                            ResourceCharge {
                                uses: 1,
                                ..ResourceCharge::default()
                            },
                        ))
                    },
                    |left, right| left == right,
                );
                out.push(match result {
                    Ok(_) => hex(&registration_root(&selected).unwrap()),
                    Err(AdmissionError::Trial(TrialError::ParentResult)) => "parent-result".into(),
                    Err(AdmissionError::Trial(TrialError::ParentPosition)) => {
                        "parent position".into()
                    }
                    Err(AdmissionError::Order | AdmissionError::Ineligible) => {
                        "registration subsequence".into()
                    }
                    Err(AdmissionError::Conflict) => "accepted conflict".into(),
                    Err(AdmissionError::Bounds) => "accepted count".into(),
                    other => panic!("unexpected admission result {other:?}"),
                });
            }
            unknown => panic!("unknown enrollment step {unknown}"),
        }
    }
    out
}

fn write_declaration(height: u64, tensor: u64, rows: (u32, u32), columns: (u32, u32)) -> Vec<u8> {
    let mut wire = 2u16.encode_to_vec();
    false.encode(&mut wire);
    height.encode(&mut wire);
    wire.extend([0, 1, 1]); // No changes, one Use, write mode.
    tensor.encode(&mut wire);
    wire.extend([0, 2]); // No slot, two coordinate spans.
    for n in [rows.0, rows.1, columns.0, columns.1] {
        n.encode(&mut wire);
    }
    height.encode(&mut wire);
    wire
}

fn opening(a: &[JsonValue]) -> Vec<String> {
    let context = TrainingContext {
        net: (4, 0),
        anchor: [1; 32],
        start: 1,
        trial: 0,
    };
    let payload = a[2].as_str().unwrap().as_bytes();
    let payload_id = h(HashContext::EditPayload, payload);
    let hide = |data: &[u8]| h_fixture_unchecked("commit-hide", data);
    let reveal = RevealCore {
        context,
        commit: [85; 32],
        author: [9; 32],
        draw: hash(&a[1]),
        salt: hash(&a[0]),
        payload: payload_id,
        length: payload.len() as u64,
        signals: 0,
    };
    let draw = TrialDraw {
        context,
        input_height: 5,
        input_block: [5; 32],
        seed: [8; 32],
        view: [7; 32],
        draw: reveal.draw,
    };
    let binding = RevealBinding {
        context,
        commit: reveal.commit,
        author: reveal.author,
        hidden: hide(&hiding_preimage(
            context,
            reveal.author,
            reveal.salt,
            payload_id,
        )),
        declaration_matches: true,
        actual_payload: payload_id,
        actual_length: reveal.length,
    };
    array(&a[3])
        .iter()
        .map(|case| {
            let (mut reveal, mut binding, mut draw) = (reveal, binding, draw);
            match case.as_str().unwrap() {
                "unchanged" => {}
                "wrong_salt" => reveal.salt = [17; 32],
                "signed_id" => reveal.commit = [17; 32],
                "author" => reveal.author = [17; 32],
                "wrong_start" => reveal.context.start = 2,
                "wrong_length" => reveal.length += 1,
                "changed_draw" => draw.draw = [17; 32],
                "different_recipe" => {
                    let mut changed = payload.to_vec();
                    changed.push(b'!');
                    binding.actual_payload = h(HashContext::EditPayload, &changed);
                    binding.actual_length += 1;
                }
                "different_declaration" => binding.declaration_matches = false,
                other => panic!("unknown opening case {other}"),
            }
            if reveal.check(binding, draw, draw.draw).is_ok() {
                "ok".into()
            } else {
                "reject".into()
            }
        })
        .collect()
}

fn codec(a: &[JsonValue]) -> Vec<String> {
    let context = TrainingContext {
        net: (
            u64_value(&a[0]).try_into().unwrap(),
            u64_value(&a[1]).try_into().unwrap(),
        ),
        start: u64_value(&a[2]),
        trial: u64_value(&a[3]),
        anchor: hash(&a[4]),
    };
    let author = hash(&a[5]);
    let salt = hash(&a[6]);
    let payload = hash(&a[7]);
    let signed = hash(&a[8]);
    let declaration = write_declaration(0, 0, (0, 1), (0, 1));
    let hidden = h_fixture_unchecked(
        "commit-hide",
        &hiding_preimage(context, author, salt, payload),
    );
    let commit = CommitmentCore {
        context,
        rules: hash(&a[11]),
        pool: hash(&a[12]),
        author,
        payer: author,
        hidden,
        bounty: None,
        expected: Some(hash(&a[10])),
        declaration: &declaration,
        fee: 0,
        stamp: 0,
    }
    .wire();
    let reveal = RevealCore {
        context,
        commit: signed,
        author,
        draw: hash(&a[9]),
        salt,
        payload,
        length: 76,
        signals: 0,
    }
    .wire();
    let core_id = h(HashContext::CommitCore, &commit);
    let mut body = TRAINING_VERSION.encode_to_vec();
    body.resize(7, 0);
    let mut prefix = TRAINING_VERSION.encode_to_vec();
    context.net.0.encode(&mut prefix);
    context.net.1.encode(&mut prefix);
    prefix.resize(574, 0);
    let mut score_core = prefix.clone();
    score_core.extend([187; 32]);
    let mut header = prefix;
    header.resize(591, 0);
    let mut commit_signed = commit.clone();
    // One byte of synthetic authority content, no sponsor.
    commit_signed.extend([1, b'x', 0]);
    let id = h(HashContext::Commit, &commit_signed);
    vec![
        hex(&hidden),
        hex(&commit),
        hex(&core_id),
        hex(&h(HashContext::CommitStamp, &commit)),
        hex(&registration_order(context, hash(&a[13]), core_id)),
        hex(&reveal),
        hex(&h(HashContext::RevealCore, &reveal)),
        hex(&h(HashContext::BlockBody, &body)),
        hex(&h(HashContext::BlockHeader, &header)),
        hex(&h(HashContext::ScoreCore, &score_core)),
        hex(&registration_root(&[id, signed]).unwrap()),
        hex(&id),
    ]
}

fn activity(a: &[JsonValue]) -> Vec<String> {
    let mut config = Config::nacre();
    let FeedForward::Moe { slots, .. } = &mut config.layers[3].feed_forward else {
        unreachable!()
    };
    let enabled = u32::from(byte(&a[1]));
    for slot in slots {
        slot.enabled = slot.id < enabled;
    }
    let gain = u64_value(&a[0]) as u32;
    let scalar = |bits| {
        let group = nacre_scorer::weights::quantize_scalar(
            nacre_scorer::weights::decode_weight(bits).unwrap(),
        )
        .unwrap();
        u128::from(group.read().unwrap() != 0)
    };
    let coefficients = [
        ("embed_tokens.weight", 0, 1),
        ("norm.weight", 0, 1),
        (HEAD, 16, 1),
        ("layers.3.post_attention_layernorm.weight", 0, scalar(gain)),
        ("layers.3.mlp.experts.0.gate_proj.weight", 0, 1),
        ("layers.3.mlp.experts.0.up_proj.weight", 0, 1),
        ("layers.3.mlp.experts.0.down_proj.weight", 0, 1),
        ("layers.3.mlp.gate.weight", 0, 1),
        ("layers.3.mlp.gate.e_score_correction_bias", 0, 1),
        ("layers.3.hc_ffn_base", 0, 1),
        ("layers.3.hc_ffn_base", 8, 1),
    ];
    let mask = DeliveryMask::new(&config, |name| {
        Ok(coefficients
            .iter()
            .any(|&(n, _, count)| n == name && count != 0))
    })
    .unwrap();
    numbers([mask.scoring_coefficients(coefficients).unwrap()])
}

fn measured_delivery(a: &[JsonValue]) -> Vec<String> {
    let offset = uint(&a[0]);
    let mut before = BTreeMap::<(usize, usize), u32>::new();
    before.insert((16, 0), 0x3f800000);
    if offset != 0 {
        before.extend((0..4).map(|c| ((0, c), 0x3f800000)));
    }
    let mut after = before.clone();
    let mut operations = Vec::new();
    let mut start = 0;
    for op in array(&a[1]) {
        let [tag, length, left, right] = ints::<4>(array(op)).map(|n| n as usize);
        let rows = if tag == 1 { left } else { 1 };
        if tag == 2 {
            let source = (0..length).map(|col| ((12, col), 0x40000000));
            before.extend(source.clone());
            after.extend(source);
        }
        let coords: Vec<_> = (0..rows)
            .flat_map(|row| (start..start + length).map(move |col| (row, col)))
            .collect();
        start += length;
        for &coord in &coords {
            after.insert(coord, if tag == 3 { 0 } else { 0x40000000 });
        }
        let values = match tag {
            0 => DeliveryValues::Replace {
                values: length as u128,
            },
            1 => DeliveryValues::LowRankAdd {
                left: left as u128,
                right: right as u128,
            },
            2 => DeliveryValues::Copy,
            3 => DeliveryValues::Zero,
            _ => panic!("operation tag"),
        };
        operations.push((values, coords));
    }
    let coefficient = |snapshot: &BTreeMap<_, _>, (row, col): (usize, usize)| {
        let start = col / 64 * 64;
        let bits = snapshot.get(&(row, col)).copied().unwrap_or(0);
        let decoded = nacre_scorer::weights::decode_weight(bits).unwrap();
        let data: Vec<_> = (start..start + 64)
            .map(|c| f32::from_bits(snapshot.get(&(row, c)).copied().unwrap_or(0)))
            .collect();
        let geometry =
            nacre_store::Geometry::new(nacre_model::Profile::NacreTiny, "fixture", &[1, 64])
                .unwrap();
        let matrix =
            nacre_scorer::weights::QuantizedMatrix::new("fixture", geometry, &data).unwrap();
        let view = matrix.view();
        let block = &view.blocks()[0];
        (
            i128::from(decoded),
            effective_coefficient(
                HEAD,
                &[154880, 512],
                block.codes()[col - start],
                block.scales()[0],
            )
            .unwrap(),
        )
    };
    let counts = [&before, &after].map(|snapshot| {
        1 + snapshot
            .keys()
            .filter(|&&coord| coefficient(snapshot, coord).1 != 0)
            .count() as u128
    }); // One final gain plus nonzero head coefficients. Exclude input lookup.
    let destinations = operations
        .into_iter()
        .map(|(values, coords)| DeliveryOperation {
            values,
            words: coords.into_iter().map(|coord| {
                let (x, before_q) = coefficient(&before, coord);
                let (y, after_q) = coefficient(&after, coord);
                DeliveryWord {
                    tensor: HEAD,
                    chunk: 0,
                    active_main: true,
                    decoded: (x, y),
                    effective: (before_q, after_q),
                }
            }),
        });
    let observed = useful_delivery(
        true,
        10,
        &counts,
        [DeliveryEdit {
            quality: 1,
            destinations,
        }],
    )
    .unwrap();
    numbers([
        observed.score_work,
        observed.bytes,
        observed.positions,
        observed.registrations,
        observed.productive_destinations,
        observed.productive_bytes,
        observed.draw_positions,
    ])
}
