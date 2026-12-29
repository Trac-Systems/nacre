use std::collections::{BTreeMap, BTreeSet};

use nacre_codec::{Error, Hash, HashContext, Reader, h, merkle_root};
use nacre_rules::{
    admission::{
        AdmissionError, CommitmentCore, Enrollment, EnrollmentContext, LandingContext,
        LiveRegistrations, RegistrationCandidate, RegistrationLedger, RegistrationParameters,
        RegistrationStart, ResourceCharge, admit_prefix, check_registration_groups,
        check_registration_root, enroll_block, registration_root, stamp_passes,
    },
    capacity::Exponents,
    trials::{TrainingContext, TrialError, TrialParameters, registration_order},
};

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Ledger {
    funds: BTreeMap<Hash, (u128, u128)>,
    ring: Vec<(Hash, u128)>,
}

impl Ledger {
    fn funded() -> Self {
        Self {
            funds: (0..=u8::MAX)
                .map(|id| ([id; 32], (1_000_000, 1_000_000)))
                .collect(),
            ring: Vec::new(),
        }
    }
}

impl RegistrationLedger for Ledger {
    fn try_burn(
        &mut self,
        candidate: &RegistrationCandidate<'_>,
        fee: u128,
    ) -> Result<bool, AdmissionError> {
        if fee == 0 {
            return Ok(true);
        }
        let Some((balance, allowance)) = self.funds.get_mut(&candidate.core.payer) else {
            return Ok(false);
        };
        if (*balance).min(*allowance) < fee {
            return Ok(false);
        }
        *balance -= fee;
        *allowance -= fee;
        self.ring.push((candidate.core.payer, fee));
        Ok(true)
    }
}

fn params() -> RegistrationParameters {
    // Stamp evaluation is exercised separately. These fixtures isolate framing,
    // sponsor debits, conflicts and branch logic from author work.
    RegistrationParameters {
        stamp_bits: 0,
        structure_bits: 0,
        free_bits: 0,
        ..RegistrationParameters::default()
    }
}

fn context(start: u64) -> TrainingContext {
    TrainingContext {
        net: (4, 0),
        anchor: [1; 32],
        start,
        trial: 0,
    }
}

struct Entry {
    core: CommitmentCore<'static>,
    signed: Vec<u8>,
    uses: u128,
    structural: bool,
}

impl Entry {
    fn new(start: u64, author: u8, payload: u8, uses: u128, structural: bool) -> Self {
        let context = context(start);
        let mut entry = Self {
            core: CommitmentCore {
                context,
                rules: [2; 32],
                pool: [3; 32],
                author: [author; 32],
                payer: [author; 32],
                hidden: [payload; 32],
                bounty: None,
                expected: None,
                declaration: &[2, 0],
                fee: params().terms(context, uses, structural).unwrap().0,
                stamp: 0,
            },
            signed: Vec::new(),
            uses,
            structural,
        };
        entry.sign_fixture(1);
        entry
    }

    fn sign_fixture(&mut self, witness: u8) {
        self.signed = self.core.wire();
        self.signed.push(witness);
    }

    fn id(&self) -> Hash {
        h(HashContext::Commit, &self.signed)
    }

    fn candidate(&self) -> RegistrationCandidate<'_> {
        RegistrationCandidate {
            signed: &self.signed,
            core: self.core,
            uses: self.uses,
            structural: self.structural,
        }
    }
}

fn start(a: u64, exponent: u64) -> RegistrationStart {
    RegistrationStart {
        context: context(a),
        heights: TrialParameters::default().opening(a).unwrap(),
        frozen: Exponents {
            registration: exponent,
            ..Exponents::default()
        },
    }
}

fn body(entries: &[Entry]) -> Vec<RegistrationCandidate<'_>> {
    let mut body: Vec<_> = entries.iter().map(Entry::candidate).collect();
    body.sort_by(|a, b| a.signed.cmp(b.signed));
    body
}

fn enroll(
    height: u64,
    starts: &BTreeMap<u64, RegistrationStart>,
    body: &[RegistrationCandidate<'_>],
    parent: &LiveRegistrations,
    ledger: &Ledger,
    preflight: impl FnMut(
        &RegistrationCandidate<'_>,
        &RegistrationStart,
    ) -> Result<bool, AdmissionError>,
) -> Result<Enrollment<Ledger>, AdmissionError> {
    enroll_block(
        params(),
        EnrollmentContext {
            height,
            last_transition: 0,
            starts,
        },
        body,
        parent,
        ledger,
        preflight,
    )
}

fn landing(a: u64, slots: u64, cells: u128) -> LandingContext {
    LandingContext {
        height: a + 17,
        start: start(a, 0),
        seed: [0x55; 32],
        parent_model: [0; 32],
        last_structure: 0,
        slots,
        through: None,
        limits: ResourceCharge {
            cells,
            ..ResourceCharge::default()
        },
    }
}

#[test]
fn registration_four_plus_four_selected_roots() {
    let a = 101;
    let starts = BTreeMap::from([(a, start(a, 0)), (a + 1, start(a + 1, 0))]);
    let first = (1..=4)
        .map(|n| Entry::new(a, n, n + 10, 1, false))
        .collect::<Vec<_>>();
    let second = (5..=8)
        .map(|n| Entry::new(a, n, n + 10, 1, false))
        .collect::<Vec<_>>();
    let initial = LiveRegistrations::default();
    let ledger = Ledger::funded();
    let first_result = enroll(a, &starts, &body(&first), &initial, &ledger, |_, _| {
        Ok(true)
    })
    .unwrap();
    let result = enroll(
        a + 1,
        &starts,
        &body(&second),
        &first_result.live,
        &first_result.ledger,
        |_, _| Ok(true),
    )
    .unwrap();
    assert_eq!(
        (first_result.burned, result.burned, result.ledger.ring.len()),
        (4400, 4400, 8)
    );

    let mut over = body(&second);
    let extra = Entry::new(a, 9, 19, 1, false);
    over.push(extra.candidate());
    assert!(matches!(
        enroll(
            a + 1,
            &starts,
            &over,
            &first_result.live,
            &first_result.ledger,
            |_, _| Ok(false)
        ),
        Err(AdmissionError::Bounds)
    ));

    let selected = [first[1].id(), second[0].id()];
    let context = landing(a, 2, 0);
    let accepted = admit_prefix(
        params(),
        &context,
        &result.live,
        &selected,
        |registration, _| Ok((registration.id, ResourceCharge::default())),
        |_, _| false,
    )
    .unwrap();
    assert_eq!(accepted, selected);
    let root = registration_root(&accepted);
    assert_eq!(root, Some(merkle_root(&selected)));
    check_registration_root(&accepted, root).unwrap();
    assert_eq!(
        check_registration_root(
            &accepted,
            Some(merkle_root(
                &first
                    .iter()
                    .chain(&second)
                    .map(Entry::id)
                    .collect::<Vec<_>>(),
            ))
        ),
        Err(AdmissionError::Root)
    );
    let context = landing(a, 1, 0);
    assert_eq!(
        admit_prefix(
            params(),
            &context,
            &result.live,
            &selected,
            |_, _| { Ok(((), ResourceCharge::default())) },
            |_, _| false
        ),
        Err(AdmissionError::Bounds)
    );
    assert_eq!(
        registration_root(&selected[1..]),
        Some(merkle_root(&selected[1..]))
    );
    assert_eq!(registration_root(&[]), None);

    let sizes = body(&second)
        .iter()
        .map(|candidate| candidate.signed.len() as u128)
        .sum::<u128>();
    assert_eq!(
        check_registration_groups(
            RegistrationParameters {
                group_bytes: sizes + 1,
                ..params()
            },
            a + 1,
            &starts,
            &body(&second)
        ),
        Ok(())
    );
    assert_eq!(
        check_registration_groups(
            RegistrationParameters {
                group_bytes: sizes,
                ..params()
            },
            a + 1,
            &starts,
            &body(&second)
        ),
        Err(AdmissionError::Bounds)
    );
    let next_group = Entry::new(a + 1, 21, 21, 1, false);
    let both = [second[0].candidate(), next_group.candidate()];
    assert_eq!(
        check_registration_groups(
            RegistrationParameters {
                registrations: 1,
                ..params()
            },
            a + 1,
            &starts,
            &both
        ),
        Ok(())
    );
}

#[test]
fn cumulative_cells_and_uses_only_on_accepted_entries() {
    let a = 101;
    let entries = [
        Entry::new(a, 1, 11, 72, false),
        Entry::new(a, 2, 12, 72, false),
    ];
    let starts = BTreeMap::from([(a, start(a, 0))]);
    let cells = 72 * 4096 * 2048;
    let charge = ResourceCharge {
        cells,
        positions: 72 * 128,
        ..ResourceCharge::default()
    };
    assert_eq!((charge.cells, charge.positions), (603_979_776, 9216));
    let registered = enroll(
        a,
        &starts,
        &body(&entries),
        &LiveRegistrations::default(),
        &Ledger::funded(),
        |_, _| Ok(charge.cells <= 1 << 30),
    )
    .unwrap();
    assert_eq!(registered.burned, 16_400);
    assert!(registered.registered.iter().all(|entry| entry.fee == 8200));
    let mut context = landing(a, 2, 1 << 30);
    context.limits.positions = 32_768;
    let mut ids = entries.each_ref().map(Entry::id);
    ids.sort_by_key(|id| {
        registration_order(
            context.start.context,
            context.seed,
            registered.live.get(id).unwrap().core_id,
        )
    });
    let check = |_: &_, _| Ok(((), charge));
    assert_eq!(
        admit_prefix(params(), &context, &registered.live, &ids, check, |_, _| {
            false
        }),
        Err(AdmissionError::Bounds)
    );
    let chosen = [entries[1].id()];
    assert_eq!(
        admit_prefix(
            params(),
            &context,
            &registered.live,
            &chosen,
            check,
            |_, _| false
        ),
        Ok(vec![()])
    );
    assert_eq!(registration_root(&chosen), Some(merkle_root(&chosen)));
    assert_eq!(
        admit_prefix(params(), &context, &registered.live, &[], check, |_, _| {
            false
        }),
        Ok(vec![])
    );
    assert_eq!(registered.ledger.ring.len(), 2);

    let mut free_start = start(1, 0);
    free_start.frozen.registration = 1; // permit a larger 04 per-candidate Use bound in the adapter
    let free_starts = BTreeMap::from([(1, free_start)]);
    for (uses, expected) in [
        (262_144, Ok(vec![()])),
        (262_145, Err(AdmissionError::Bounds)),
    ] {
        let free = Entry {
            uses,
            ..Entry::new(1, 3, 13, 262_144, false)
        };
        let res = enroll(
            1,
            &free_starts,
            &[free.candidate()],
            &LiveRegistrations::default(),
            &Ledger::default(),
            |_, _| Ok(true),
        )
        .unwrap();
        let mut context = landing(1, 1, 0);
        context.start = free_start;
        context.limits.uses = 262_144;
        assert_eq!(
            admit_prefix(
                params(),
                &context,
                &res.live,
                &[free.id()],
                |_, _| Ok((
                    (),
                    ResourceCharge {
                        uses,
                        ..ResourceCharge::default()
                    }
                )),
                |_, _| false
            ),
            expected
        );
    }
}

#[test]
fn omitted_structural_reservation_and_reversed_priority() {
    let a = 101;
    let starts = BTreeMap::from([(a, start(a, 0))]);
    let growth = Entry::new(a, 1, 11, 1, true);
    let repair = Entry::new(a, 2, 12, 1, false);
    let initial = LiveRegistrations::default();
    let ledger = Ledger::funded();
    let first = enroll(
        a,
        &starts,
        &[growth.candidate()],
        &initial,
        &ledger,
        |_, _| Ok(true),
    )
    .unwrap();
    let res = enroll(
        a + 1,
        &starts,
        &[repair.candidate()],
        &first.live,
        &first.ledger,
        |_, _| Ok(true),
    )
    .unwrap();
    assert_eq!((first.burned, res.burned), (101_100, 1100));
    let mut context = landing(a, 2, 0);
    let selected = [growth.id(), repair.id()];
    for id in selected {
        assert_eq!(
            admit_prefix(
                params(),
                &context,
                &res.live,
                &[id],
                |_, _| { Ok(((), ResourceCharge::default())) },
                |_, _| true
            ),
            Ok(vec![()])
        );
    }
    assert_eq!(
        admit_prefix(
            params(),
            &context,
            &res.live,
            &selected,
            |_, _| { Ok(((), ResourceCharge::default())) },
            |_, _| true
        ),
        Err(AdmissionError::Conflict)
    );
    assert_eq!(res.ledger.ring, vec![([1; 32], 101_100), ([2; 32], 1100)]);
    assert!(ledger.ring.is_empty());
    assert!(initial.get(&growth.id()).is_none());

    let same_height = enroll(
        a,
        &starts,
        &[growth.candidate(), repair.candidate()],
        &initial,
        &ledger,
        |_, _| Ok(true),
    )
    .unwrap();
    let core_a = same_height.live.get(&growth.id()).unwrap().core_id;
    let core_b = same_height.live.get(&repair.id()).unwrap().core_id;
    let mut seen = [false; 2];
    for seed in 0..=u8::MAX {
        context.seed = [seed; 32];
        let earlier = registration_order(context.start.context, context.seed, core_a)
            < registration_order(context.start.context, context.seed, core_b);
        let order = if earlier {
            selected
        } else {
            [selected[1], selected[0]]
        };
        let admitted = admit_prefix(
            params(),
            &context,
            &same_height.live,
            &order,
            |entry, _| Ok((entry.id, ResourceCharge::default())),
            |_, _| false,
        )
        .unwrap();
        assert_eq!(admitted, order);
        seen[usize::from(earlier)] = true;
        if seen == [true; 2] {
            break;
        }
    }
    assert_eq!(seen, [true; 2]);
}

#[test]
fn exclusive_turns_and_funded_sponsors() {
    let starts = BTreeMap::from([
        (1, start(1, 0)),
        (2, start(2, 0)),
        (18, start(18, 0)),
        (19, start(19, 0)),
    ]);
    let entry = Entry::new(1, 1, 11, 1, false);
    let mut second_proof = Entry::new(1, 1, 11, 1, false);
    second_proof.sign_fixture(2);
    let initial = LiveRegistrations::default();
    let no_money = Ledger::default();
    let first = enroll(
        1,
        &starts,
        &[entry.candidate(), second_proof.candidate()],
        &initial,
        &no_money,
        |_, _| Ok(true),
    )
    .unwrap();
    assert_eq!(first.registered.len(), 1);
    assert_eq!(first.registered[0].id, entry.id());
    assert_eq!(first.burned, 0);
    assert!(matches!(
        enroll(
            1,
            &starts,
            &[entry.candidate(), entry.candidate()],
            &initial,
            &no_money,
            |_, _| Ok(true)
        ),
        Err(AdmissionError::Order)
    ));
    for height in [2, 18] {
        let same_author = Entry::new(height, 1, 12, 1, false);
        let same_payload = Entry::new(height, 2, 11, 1, false);
        let blocked = enroll(
            height,
            &starts,
            &[same_author.candidate(), same_payload.candidate()],
            &first.live,
            &no_money,
            |_, _| Ok(true),
        )
        .unwrap();
        assert_eq!((blocked.registered.len(), blocked.burned), (1, 0));
    }
    let mut live = first.live.clone();
    assert!(live.finish_height(17, false, &BTreeSet::new()).is_empty());
    assert_eq!(
        live.finish_height(18, false, &BTreeSet::new()),
        vec![entry.id()]
    );
    let retry = Entry::new(19, 1, 11, 1, false);
    assert_eq!(
        enroll(
            19,
            &starts,
            &[retry.candidate()],
            &live,
            &no_money,
            |_, _| Ok(true)
        )
        .unwrap()
        .registered
        .len(),
        1
    );
    let mut switched = first.live.clone();
    assert_eq!(
        switched.finish_height(1, true, &BTreeSet::new()),
        vec![entry.id()]
    );
    let branch = Entry::new(2, 2, 11, 1, false);
    assert_eq!(
        enroll(
            2,
            &starts,
            &[branch.candidate()],
            &initial,
            &no_money,
            |_, _| Ok(true)
        )
        .unwrap()
        .registered
        .len(),
        1
    );

    let a = 101;
    let starts = BTreeMap::from([(a, start(a, 0))]);
    let mut sponsored = [
        Entry::new(a, 1, 10, 1, false),
        Entry::new(a, 2, 11, 1, false),
    ];
    for entry in &mut sponsored {
        entry.core.payer = [3; 32];
        entry.sign_fixture(1);
    }
    for funds in [(1100, 2200), (2200, 1100)] {
        let ledger = Ledger {
            funds: BTreeMap::from([([3; 32], funds)]),
            ring: Vec::new(),
        };
        let mut preflighted = 0;
        let result = enroll(a, &starts, &body(&sponsored), &initial, &ledger, |_, _| {
            preflighted += 1;
            Ok(true)
        })
        .unwrap();
        assert_eq!(
            (preflighted, result.registered.len(), result.burned),
            (2, 1, 1100)
        );
        assert_eq!(result.ledger.ring, vec![([3; 32], 1100)]);
    }
}

#[test]
fn named_parent_competition_and_paid_forfeits() {
    let a = 101;
    let starts = BTreeMap::from([
        (a, start(a, 0)),
        (a + 1, start(a + 1, 0)),
        (a + 2, start(a + 2, 0)),
    ]);
    let u = Entry::new(a, 1, 11, 1, false);
    let ux = [0x21; 32];
    let mut v = Entry::new(a + 1, 2, 12, 1, false);
    let mut v2 = Entry::new(a + 1, 4, 14, 1, false);
    for entry in [&mut v, &mut v2] {
        entry.core.expected = Some(ux);
        entry.core.payer = [9; 32];
        entry.sign_fixture(1);
    }
    let vy = [0x22; 32];
    let mut w = Entry::new(a + 2, 3, 13, 1, false);
    w.core.expected = Some(vy);
    w.sign_fixture(1);
    let initial = LiveRegistrations::default();
    let ledger = Ledger::funded();
    let u_result = enroll(a, &starts, &[u.candidate()], &initial, &ledger, |_, _| {
        Ok(true)
    })
    .unwrap();
    let v_result = enroll(
        a + 1,
        &starts,
        &[v.candidate()],
        &u_result.live,
        &u_result.ledger,
        |_, _| Ok(true),
    )
    .unwrap();
    let w_result = enroll(
        a + 2,
        &starts,
        &[w.candidate()],
        &v_result.live,
        &v_result.ledger,
        |_, _| Ok(true),
    )
    .unwrap();
    assert_eq!(u_result.burned + v_result.burned + w_result.burned, 3300);
    assert_eq!(
        w_result.ledger.ring,
        [([1; 32], 1100), ([9; 32], 1100), ([3; 32], 1100)]
    );
    assert_eq!(w_result.ledger.funds[&[2; 32]], (1_000_000, 1_000_000));
    let mut expired = w_result.live.clone();
    for (height, id) in [(a + 17, u.id()), (a + 18, v.id()), (a + 19, w.id())] {
        assert_eq!(
            expired.finish_height(height, false, &BTreeSet::new()),
            vec![id]
        );
    }
    assert_eq!(v_result.ledger.funds[&[3; 32]], (1_000_000, 1_000_000));
    assert_eq!(
        enroll(
            a + 2,
            &starts,
            &[w.candidate()],
            &v_result.live,
            &v_result.ledger,
            |_, _| Ok(true)
        )
        .unwrap()
        .burned,
        1100
    );

    let siblings = enroll(
        a + 1,
        &starts,
        &[v.candidate(), v2.candidate()],
        &u_result.live,
        &u_result.ledger,
        |_, _| Ok(true),
    )
    .unwrap();
    let mut context = landing(a + 1, 2, 0);
    context.parent_model = ux;
    let mut calls = 0;
    for ids in [[v.id(), v2.id()], [v2.id(), v.id()]] {
        assert_eq!(
            admit_prefix(
                params(),
                &context,
                &siblings.live,
                &ids[..1],
                |_, _| { Ok(((), ResourceCharge::default())) },
                |_, _| false
            ),
            Ok(vec![()])
        );
        assert_eq!(
            admit_prefix(
                params(),
                &context,
                &siblings.live,
                &ids,
                |_, _| {
                    calls += 1;
                    Ok(((), ResourceCharge::default()))
                },
                |_, _| false
            ),
            Err(AdmissionError::Trial(TrialError::ParentPosition))
        );
    }
    assert_eq!(calls, 2);
    context.parent_model = [0; 32];
    assert_eq!(
        admit_prefix(
            params(),
            &context,
            &siblings.live,
            &[v.id()],
            |_, _| { panic!("a missing signed parent must fail before applying or scoring") },
            |_: &(), _| false
        ),
        Err(AdmissionError::Trial(TrialError::ParentResult))
    );
}

#[test]
fn v6_commit_options_and_default_fees() {
    let p = RegistrationParameters::default();
    for (a, j, structural, fee, bits) in [
        (100, 0, false, 0, 24),
        (101, 2, false, 1100, 20),
        (101, 2, true, 101_100, 24),
        (101, 3, true, 0, 28),
    ] {
        assert_eq!(
            p.terms(
                TrainingContext {
                    trial: j,
                    ..context(a)
                },
                1,
                structural
            ),
            Ok((fee, bits))
        );
    }
    assert_eq!(
        p.terms(context(101), 2678, false).unwrap().0 * 18,
        4_838_400
    );
    assert_eq!(p.terms(context(101), 1, false).unwrap().0 * 17, 18_700);
    assert_eq!(p.terms(context(101), 1, false).unwrap().0 * 18, 19_800);
    let entry = Entry::new(101, 1, 11, 1, false);
    let none = entry.core.wire();
    let model = [0x22; 32];
    let some = CommitmentCore {
        expected: Some(model),
        ..entry.core
    }
    .wire();
    let l = entry.core.declaration.len();
    assert_eq!((none.len(), some.len()), (244 + l, 276 + l));
    assert_eq!(&some[219..220], &[1]);
    assert_eq!(&some[220..252], &model);
    assert_eq!(none[219], 0);
    let decode_declaration = |reader: &mut Reader<'_>| {
        if reader.take(2)? == [2, 0] {
            Ok(())
        } else {
            Err(Error::InvalidValue("fixture declaration"))
        }
    };
    let decoded =
        CommitmentCore::decode_prefix(&mut Reader::new(&some), decode_declaration).unwrap();
    assert_eq!(
        decoded,
        CommitmentCore {
            expected: Some(model),
            ..entry.core
        }
    );
    for length in [219, 220, 251, some.len() - 1] {
        assert!(
            CommitmentCore::decode_prefix(&mut Reader::new(&some[..length]), decode_declaration)
                .is_err()
        );
    }
    for (offset, value) in [(0, 3), (0, 4), (0, 5), (219, 2)] {
        let mut bad = some.clone();
        bad[offset] = value;
        assert!(CommitmentCore::decode_prefix(&mut Reader::new(&bad), decode_declaration).is_err());
    }
    let swapped = CommitmentCore {
        expected: Some([0x11; 32]),
        ..entry.core
    }
    .wire();
    assert_ne!(
        h(HashContext::CommitCore, &some),
        h(HashContext::CommitCore, &swapped)
    );
    for (bounty, expected, core) in [
        (None, None, 244),
        (None, Some(model), 276),
        (Some([4; 32]), None, 276),
        (Some([4; 32]), Some(model), 308),
    ] {
        let actual = CommitmentCore {
            bounty,
            expected,
            ..entry.core
        }
        .wire()
        .len()
            - l;
        assert_eq!((actual, actual + 3382), (core, core + 3382));
    }
    assert_eq!(308 + 8_388_608 + 2 * (3 + 32_768), 8_454_458); // sponsor option tag counted separately
    assert_eq!(308 + 8_388_608 + 2 * (3 + 32_768) + 1, 8_454_459);
    let digest = h(HashContext::CommitStamp, &some);
    let leading = digest.iter().take_while(|&&byte| byte == 0).count() as u32 * 8
        + digest
            .iter()
            .find(|&&byte| byte != 0)
            .map_or(0, |byte| byte.leading_zeros());
    assert!(stamp_passes(&some, leading));
    assert!(!stamp_passes(&some, leading + 1));
    assert!(!stamp_passes(&some, 257));
}

#[test]
fn eighteen_rotating_live_turns_through_deadline() {
    let starts = (1..=19).map(|height| (height, start(height, 0))).collect();
    let mut live = LiveRegistrations::default();
    let ledger = Ledger::default();
    for n in 1..=18u8 {
        let height = u64::from(n);
        let fresh = Entry::new(height, n, n + 32, 1, false);
        let duplicate = Entry::new(height, 1, 200, 1, false);
        let mut candidates = vec![fresh.candidate()];
        if n == 18 {
            candidates.insert(0, duplicate.candidate());
        }
        let result = enroll(height, &starts, &candidates, &live, &ledger, |_, _| {
            Ok(true)
        })
        .unwrap();
        assert_eq!(
            (
                result.registered.len(),
                result.registered[0].id,
                result.burned
            ),
            (1, fresh.id(), 0)
        );
        live = result.live;
        let forfeits = live.finish_height(height, false, &BTreeSet::new());
        assert_eq!(forfeits.len(), usize::from(n == 18));
    }
    let retry = Entry::new(19, 1, 200, 1, false);
    let result = enroll(19, &starts, &[retry.candidate()], &live, &ledger, |_, _| {
        Ok(true)
    })
    .unwrap();
    assert_eq!((result.registered.len(), result.burned), (1, 0));
}
