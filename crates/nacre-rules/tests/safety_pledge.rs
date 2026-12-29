//! Commitment 8 layout, pledged enrollment and safety body limits.

use std::collections::BTreeMap;

use nacre_codec::{Error, Hash, Reader};
use nacre_rules::{
    PLEDGED_VERSION, PledgedCore,
    admission::{
        AdmissionError, BodyTx, EnrollmentContext, LiveRegistrations, Pledge, PledgeLedger,
        PledgedCandidate, PledgedEnrollment, RegistrationParameters, RegistrationStart,
        SafetyAttempts, check_safety_body, enroll_pledged_block,
    },
    capacity::Exponents,
    trials::{TrainingContext, TrialParameters},
};

const PLEDGE: u128 = 4_000_000;
const REVIEW_BLOCKS: u64 = 2016;
const A: Hash = [0x22; 32];
const B: Hash = [0x33; 32];

fn context(start: u64) -> TrainingContext {
    TrainingContext {
        net: (3, 0),
        anchor: [1; 32],
        start,
        trial: 0,
    }
}

fn params() -> RegistrationParameters {
    RegistrationParameters {
        stamp_bits: 0,
        structure_bits: 0,
        free_bits: 0,
        ..RegistrationParameters::default()
    }
}

fn core(start: u64, author: Hash, payer: Hash, declaration: &[u8]) -> PledgedCore<'_> {
    PledgedCore {
        context: context(start),
        rules: [2; 32],
        pool: [3; 32],
        author,
        payer,
        hidden: [4; 32],
        bounty: None,
        expected: None,
        declaration,
        fee: params().terms(context(start), 1, false).unwrap().0,
        deposit: PLEDGE,
        repair_only: false,
        stamp: 0,
    }
}

fn signed(core: PledgedCore<'_>) -> Vec<u8> {
    let mut signed = core.wire();
    // Stand-in for the three authority slots, checked by the ledger.
    signed.extend_from_slice(&[0xa5; 3]);
    signed
}

fn start(a: u64) -> RegistrationStart {
    RegistrationStart {
        context: context(a),
        heights: TrialParameters::default().opening(a).unwrap(),
        frozen: Exponents::default(),
    }
}

/// Spendable balances. The pledge principal always comes from the author.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Funds {
    spendable: BTreeMap<Hash, u128>,
    held: Vec<Pledge>,
    burned: u128,
}

impl PledgeLedger for Funds {
    fn try_pledge(
        &mut self,
        candidate: &PledgedCandidate<'_>,
        fee: u128,
        pledge: &Pledge,
    ) -> Result<bool, AdmissionError> {
        let core = candidate.core;
        let mut next = self.clone();
        let mut debit = |account: Hash, amount: u128| {
            let balance = next.spendable.entry(account).or_default();
            match balance.checked_sub(amount) {
                Some(rest) => {
                    *balance = rest;
                    true
                }
                None => false,
            }
        };
        // Debit before credit: the author's principal, then the fee from
        // the payer (the author when self-paid).
        if pledge.author != core.author
            || !debit(core.author, pledge.principal)
            || !debit(core.payer, fee)
        {
            return Ok(false);
        }
        next.burned += fee;
        next.held.push(*pledge);
        *self = next;
        Ok(true)
    }
}

fn enroll(
    height: u64,
    starts: &BTreeMap<u64, RegistrationStart>,
    body: &[PledgedCandidate<'_>],
    funds: &Funds,
) -> Result<PledgedEnrollment<Funds>, AdmissionError> {
    enroll_pledged_block(
        params(),
        PLEDGE,
        EnrollmentContext {
            height,
            last_transition: 0,
            starts,
        },
        body,
        &LiveRegistrations::default(),
        funds,
        |_, _| Ok(true),
    )
}

#[test]
fn pledged_core_offsets() {
    let declaration = [2, 0, 7, 7, 7];
    let l = declaration.len();
    let core = core(183, [0x11; 32], A, &declaration);
    let wire = core.wire();
    let offsets = core.offsets();
    assert_eq!(wire.len(), 261 + l);
    assert_eq!(offsets.len, 261 + l);
    assert_eq!(wire[..2], PLEDGED_VERSION.to_le_bytes());
    assert_eq!((offsets.declaration, offsets.fee), (220, 220 + l));
    assert_eq!(
        (offsets.deposit, offsets.repair_only, offsets.stamp),
        (236 + l, 252 + l, 253 + l)
    );
    assert_eq!(wire[offsets.declaration..offsets.fee], declaration);
    assert_eq!(
        wire[offsets.deposit..offsets.repair_only],
        PLEDGE.to_le_bytes()
    );
    assert_eq!(wire[offsets.repair_only], 0);

    // Each present option adds 32 to every later offset and the length.
    let with_options = PledgedCore {
        bounty: Some([5; 32]),
        expected: Some([6; 32]),
        ..core
    };
    let both = with_options.offsets();
    assert_eq!(both.declaration, 284);
    assert_eq!(both.len, 325 + l);
    assert_eq!(with_options.wire().len(), both.len);

    fn read(bytes: &[u8], l: usize) -> Result<(PledgedCore<'_>, usize), Error> {
        let mut reader = Reader::new(bytes);
        PledgedCore::decode_prefix(&mut reader, |r| r.take(l).map(drop))
            .map(|core| (core, reader.remaining()))
    }
    assert_eq!(read(&wire, l), Ok((core, 0)));
    // repair_only is a strict Boolean.
    let mut bad = wire.clone();
    bad[offsets.repair_only] = 2;
    assert_eq!(read(&bad, l), Err(Error::InvalidBool(2)));
    // Earlier commitment versions do not decode here.
    let mut old = wire.clone();
    old[..2].copy_from_slice(&7u16.to_le_bytes());
    assert!(read(&old, l).is_err());
    assert_ne!(core.core_id(), core.stamp_id());
}

/// The payer funds only the fee. The pledge always debits the author.
#[test]
fn payer_is_not_bond_owner() {
    let a = 183;
    let starts = BTreeMap::from([(a, start(a))]);
    assert_eq!(starts[&a].heights.landing, 200);
    let declaration = [2, 0];
    let core = core(a, A, B, &declaration);
    let fee = core.fee;
    assert!(fee > 0);
    let bytes = signed(core);
    let candidate = PledgedCandidate {
        signed: &bytes,
        core,
        uses: 1,
        structural: false,
    };
    let funds = |author: u128, payer: u128| Funds {
        spendable: BTreeMap::from([(A, author), (B, payer)]),
        ..Funds::default()
    };

    // Exact principal in A, fee paid by B.
    let done = enroll(a, &starts, &[candidate], &funds(PLEDGE, fee)).unwrap();
    let ledger = &done.ledger;
    assert_eq!(ledger.spendable[&A], 0);
    assert_eq!(ledger.spendable[&B], 0);
    assert_eq!(
        (done.burned, done.pledged, ledger.burned),
        (fee, PLEDGE, fee)
    );
    let (registration, pledge) = done.registered[0];
    assert_eq!(registration.payer, B);
    assert_eq!(
        pledge,
        Pledge {
            commit: registration.id,
            author: A,
            b: 200,
            principal: PLEDGE,
            landed: false,
        }
    );
    assert_eq!(ledger.held, [pledge]);
    assert_eq!(pledge.return_height(REVIEW_BLOCKS), Ok(201));

    // A short by one with B wealthy: skip, no fee and no hold.
    let short = funds(PLEDGE - 1, u128::MAX / 2);
    let skipped = enroll(a, &starts, &[candidate], &short).unwrap();
    assert!(skipped.registered.is_empty());
    assert_eq!(skipped.ledger, short);
    assert_eq!((skipped.burned, skipped.pledged), (0, 0));

    // A wealthy payer cannot substitute for the author's principal, and the
    // author's funds do not pay a distinct payer's fee.
    let skipped = enroll(a, &starts, &[candidate], &funds(PLEDGE + fee, fee - 1)).unwrap();
    assert!(skipped.registered.is_empty());

    // A self-paid attempt needs the principal plus the fee.
    let own = PledgedCore { payer: A, ..core };
    let own_bytes = signed(own);
    let own_candidate = PledgedCandidate {
        signed: &own_bytes,
        core: own,
        ..candidate
    };
    for (balance, enrolled) in [(PLEDGE + fee - 1, false), (PLEDGE + fee, true)] {
        let done = enroll(a, &starts, &[own_candidate], &funds(balance, 0)).unwrap();
        assert_eq!(done.registered.len(), usize::from(enrolled));
    }
}

#[test]
fn deposit_must_equal_the_author_pledge() {
    let a = 183;
    let starts = BTreeMap::from([(a, start(a))]);
    let declaration = [2, 0];
    let rich = Funds {
        spendable: BTreeMap::from([(A, u128::MAX / 2), (B, u128::MAX / 2)]),
        ..Funds::default()
    };
    for deposit in [0, PLEDGE - 1, PLEDGE + 1] {
        let core = PledgedCore {
            deposit,
            ..core(a, A, B, &declaration)
        };
        let bytes = signed(core);
        let candidate = PledgedCandidate {
            signed: &bytes,
            core,
            uses: 1,
            structural: false,
        };
        let done = enroll(a, &starts, &[candidate], &rich).unwrap();
        assert!(done.registered.is_empty(), "deposit {deposit}");
        assert_eq!(done.ledger, rich);
    }
    // A work-only attempt waives only the fee, never the pledge.
    let late = 184;
    let starts = BTreeMap::from([(late, start(late))]);
    let free = PledgedCore {
        context: TrainingContext {
            trial: 3,
            ..context(late)
        },
        fee: 0,
        ..core(late, A, A, &declaration)
    };
    let starts = BTreeMap::from([(
        late,
        RegistrationStart {
            context: free.context,
            ..starts[&late]
        },
    )]);
    let bytes = signed(free);
    let candidate = PledgedCandidate {
        signed: &bytes,
        core: free,
        uses: 1,
        structural: false,
    };
    let only_pledge = Funds {
        spendable: BTreeMap::from([(A, PLEDGE)]),
        ..Funds::default()
    };
    let done = enroll(late, &starts, &[candidate], &only_pledge).unwrap();
    assert_eq!((done.burned, done.pledged), (0, PLEDGE));
    let poorer = Funds {
        spendable: BTreeMap::from([(A, PLEDGE - 1)]),
        ..Funds::default()
    };
    assert!(
        enroll(late, &starts, &[candidate], &poorer)
            .unwrap()
            .registered
            .is_empty()
    );
}

/// A repair registers only with a prediction and without a bounty. A
/// mismatch skips before the turn, the fee or the pledge.
#[test]
fn repair_terms_are_checked_at_registration() {
    let a = 183;
    let starts = BTreeMap::from([(a, start(a))]);
    let declaration = [2, 0];
    let ordinary = core(a, A, A, &declaration);
    let fee = ordinary.fee;
    assert!(fee > 0);
    let funds = Funds {
        spendable: BTreeMap::from([(A, PLEDGE + fee)]),
        ..Funds::default()
    };
    // A lower hidden opening sorts every repair before the ordinary record.
    let repair = |expected, bounty| PledgedCore {
        hidden: [0; 32],
        repair_only: true,
        expected,
        bounty,
        ..ordinary
    };
    let cores = [
        repair(None, None),
        repair(Some([6; 32]), Some([5; 32])),
        repair(None, Some([5; 32])),
        repair(Some([6; 32]), None),
        ordinary,
    ];
    let bytes = cores.map(signed);
    let candidates: Vec<_> = cores
        .iter()
        .zip(&bytes)
        .map(|(core, bytes)| PledgedCandidate {
            signed: bytes,
            core: *core,
            uses: 1,
            structural: false,
        })
        .collect();
    let mut checked = 0;
    let mut run = |body: &[PledgedCandidate<'_>]| {
        enroll_pledged_block(
            params(),
            PLEDGE,
            EnrollmentContext {
                height: a,
                last_transition: 0,
                starts: &starts,
            },
            body,
            &LiveRegistrations::default(),
            &funds,
            |_, _| {
                checked += 1;
                Ok(true)
            },
        )
        .unwrap()
    };
    for bad in &candidates[..3] {
        let done = run(std::slice::from_ref(bad));
        assert!(done.registered.is_empty());
        assert_eq!(done.ledger, funds);
        assert_eq!((done.burned, done.pledged), (0, 0));
        assert!(!done.live.occupies(&A));
    }
    // A skipped repair leaves the author's turn to a later valid record.
    for good in [3, 4] {
        assert!(bytes[0] < bytes[good]);
        let done = run(&[candidates[0], candidates[good]]);
        let [(registration, pledge)] = done.registered[..] else {
            panic!("one registration");
        };
        assert_eq!(
            registration.id,
            nacre_codec::h(nacre_codec::HashContext::Commit, &bytes[good])
        );
        assert_eq!((done.burned, done.pledged), (fee, PLEDGE));
        assert_eq!(done.ledger.spendable[&A], 0);
        assert_eq!(pledge.return_height(REVIEW_BLOCKS), Ok(201));
        assert!(done.live.occupies(&A));
    }
    // Only the two well-formed records reached the preflight.
    assert_eq!(checked, 2);
}

#[test]
fn pledge_return_moves_once_on_acceptance() {
    let pledge = Pledge {
        commit: [0x11; 32],
        author: A,
        b: 200,
        principal: PLEDGE,
        landed: false,
    };
    assert_eq!(pledge.return_height(REVIEW_BLOCKS), Ok(201));
    let landed = pledge.land(200).unwrap();
    assert!(landed.landed);
    assert_eq!(landed.return_height(REVIEW_BLOCKS), Ok(2217));
    assert_eq!(landed.land(200), Err(AdmissionError::Ineligible));
    assert_eq!(pledge.land(201), Err(AdmissionError::Ineligible));
    let top = Pledge {
        b: u64::MAX,
        ..pledge
    };
    assert_eq!(
        top.return_height(REVIEW_BLOCKS),
        Err(AdmissionError::Arithmetic)
    );
}

#[test]
fn safety_attempt_counts_and_body_order() {
    let tx = |tags: &'static [u8], sender: u8, nonce: u64, id: u8| BodyTx {
        tags,
        sender: [sender; 32],
        lane: 0,
        nonce,
        id: [id; 32],
    };
    // Four 58 and one 59 per block, counting attempts.
    let mut attempts = SafetyAttempts::default();
    for _ in 0..4 {
        attempts = attempts.include(&[58]).unwrap();
    }
    assert_eq!(attempts.include(&[58]), Err(AdmissionError::Bounds));
    attempts = attempts.include(&[59]).unwrap();
    assert_eq!(attempts.include(&[59]), Err(AdmissionError::Bounds));
    assert_eq!(attempts.include(&[0]), Ok(attempts));
    assert_eq!(
        SafetyAttempts::default().include(&[0, 58]),
        Err(AdmissionError::Framing)
    );

    // A first 55 keeps its place. The rest sort by sender, lane, nonce, ID.
    let body = [
        tx(&[55], 9, 0, 1),
        tx(&[58], 1, 0, 2),
        tx(&[59], 1, 1, 3),
        tx(&[0], 2, 0, 4),
    ];
    assert_eq!(
        check_safety_body(&body),
        Ok(SafetyAttempts {
            commits: 1,
            opens: 1
        })
    );
    // A 59 before its 58 is a bad sort.
    let reversed = [tx(&[59], 1, 1, 3), tx(&[58], 1, 0, 2)];
    assert_eq!(check_safety_body(&reversed), Err(AdmissionError::Order));
    // A later 55 is sorted like any other Tx.
    let late = [tx(&[58], 1, 0, 2), tx(&[55], 0, 0, 1)];
    assert_eq!(check_safety_body(&late), Err(AdmissionError::Order));
    let duplicate = [tx(&[0], 1, 0, 2), tx(&[0], 1, 1, 2)];
    assert_eq!(check_safety_body(&duplicate), Err(AdmissionError::Conflict));
    let fifth: Vec<_> = (0..5).map(|n| tx(&[58], 1, n, n as u8)).collect();
    assert_eq!(check_safety_body(&fifth), Err(AdmissionError::Bounds));
}
