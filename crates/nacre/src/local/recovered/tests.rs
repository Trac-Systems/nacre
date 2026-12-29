use std::cell::Cell;

use super::*;

fn core(commit: Hash, draw: u8) -> RevealCore {
    RevealCore {
        context: TrainingContext {
            net: (7, 0),
            anchor: [3; 32],
            start: 10,
            trial: 9,
        },
        commit,
        author: [4; 32],
        draw: [draw; 32],
        salt: [5; 32],
        payload: [6; 32],
        length: 100,
        signals: 0,
    }
}

/// Signed reveal bytes: the core wire, then the authority framing.
fn signed(commit: Hash, draw: u8, authority: usize) -> Vec<u8> {
    let mut wire = core(commit, draw).wire();
    assert_eq!(wire.len(), RevealCore::BYTES);
    wire.push(authority as u8);
    wire.extend(std::iter::repeat_n(0xee, authority));
    wire
}

fn review(commit: Hash, signed: &[u8]) -> Review {
    Review {
        commit,
        opening: h(HashContext::Reveal, signed),
        author: [4; 32],
        seed: [1; 32],
        view: [2; 32],
        draw: [1; 32],
        input: [3; 32],
        payload: [6; 32],
        length: 100,
        signed_length: signed.len() as u64,
        signals: 0,
        landing: 27,
        expected: None,
        rebase: false,
    }
}

#[test]
fn the_commitment_offset_follows_the_reveal_wire() {
    // Version, network, fork, anchor, start and trial precede the commit.
    assert_eq!(commit_offset(), 2 + 4 + 4 + 32 + 8 + 8);
}

#[test]
fn a_landed_opening_is_found_only_by_its_exact_signed_bytes() {
    const COMMIT: Hash = [0x42; 32];
    let ours = signed(COMMIT, 1, 40);
    let other = signed(COMMIT, 2, 40);
    let wanted = review(COMMIT, &ours);
    // Block start, middle and end positions, next to another opening of
    // the same commitment.
    for (before, after) in [(0, 0), (17, 33), (500, 0)] {
        let mut body = vec![0x11; before];
        body.extend(&other);
        body.extend(&ours);
        body.extend(vec![0x22; after]);
        assert!(carries_opening(&body, &wanted), "{before}/{after}");
        assert!(!carries_opening(&body, &review([0x43; 32], &ours)));
    }
    // The other draw's opening alone does not count.
    assert!(!carries_opening(&other, &wanted));
    // One byte short at the end of the block, and a signed length one
    // below and one above the decision's.
    assert!(!carries_opening(&ours[..ours.len() - 1], &wanted));
    for delta in [-1i64, 1] {
        let mut changed = wanted;
        changed.signed_length = (ours.len() as i64 + delta) as u64;
        let mut body = ours.clone();
        body.push(0);
        assert!(!carries_opening(&body, &changed), "{delta}");
    }
    // A length below the fixed core cannot be a signed reveal.
    let mut short = wanted;
    short.signed_length = RevealCore::BYTES as u64 - 1;
    assert!(!carries_opening(&ours, &short));
    // A commitment occurrence too close to the block start is skipped.
    let mut early = COMMIT.to_vec();
    early.extend(&ours);
    assert!(carries_opening(&early, &wanted));
    assert!(!carries_opening(&COMMIT, &wanted));
}

#[test]
fn the_seal_exit_is_the_first_height_without_escrow() {
    // Escrowed at the inclusion height 12, gone from `exit` on.
    let (low, high) = (12, 40);
    for exit in [13, 14, 26, 39, 40] {
        let calls = Cell::new(0);
        let found = first_absent(low, high, |height| {
            calls.set(calls.get() + 1);
            Ok::<_, ()>(height < exit)
        });
        assert_eq!(found, Ok(Some(exit)), "exit {exit}");
        assert!(calls.get() <= 6, "bounded lookups for exit {exit}");
    }
    // Still escrowed at the head: no outcome yet.
    assert_eq!(first_absent(low, high, |_| Ok::<_, ()>(true)), Ok(None));
    // Head at, and one below, the inclusion height.
    for head in [low - 1, low] {
        assert_eq!(first_absent(low, head, |_| Ok::<_, ()>(false)), Ok(None));
    }
    // Head one above: the only candidate height.
    assert_eq!(
        first_absent(low, low + 1, |height| Ok::<_, ()>(height <= low)),
        Ok(Some(low + 1))
    );
    // A failed ledger read is never an outcome.
    assert_eq!(
        first_absent(low, high, |height| if height == high {
            Err("read")
        } else {
            Ok(true)
        }),
        Err("read")
    );
}

#[test]
fn recovery_refusals_keep_their_shared_codes() {
    use recovery::Error;

    for (error, expected) in [
        (Error::Unavailable, Code::Unavailable),
        (Error::NotFound, Code::NotFound),
        (Error::Settled, Code::StaleReference),
        (Error::NotEnrolled, Code::StaleReference),
        (Error::Disclosed, Code::StaleReference),
        (Error::Branch, Code::WrongBranch),
        (Error::Window, Code::Expired),
        (Error::Expired, Code::Expired),
        (Error::Approval, Code::HumanActionRequired),
        (Error::Authority, Code::PermissionDenied),
        (Error::Busy, Code::Busy),
    ] {
        assert_eq!(code(error), expected);
    }
}

#[test]
fn finalized_registration_settles_without_a_saved_inclusion() {
    use crate::{
        local::{
            obligations::{Assignment, Enrollment, Progress},
            roots::Root,
        },
        training::reveal::tests::with_registered_edit,
    };
    with_registered_edit(|node, path, id| {
        let data = Root::approve_data(path.to_str().unwrap()).unwrap();
        let mut store = Obligations::open(&data).unwrap();
        let pin = node.read(Select::Head).unwrap();
        let at = pin.at();
        let deadline = pin.trial(1).unwrap();
        store
            .prepare(
                "operator",
                &pin,
                Enrollment {
                    id,
                    submission: id,
                    kind: Kind::Edit,
                    at,
                },
                Some(Assignment { at, deadline }),
                b"fixture duty",
            )
            .unwrap();
        store
            .transmit("operator", &pin, id, |_| Ok(()), |_| Ok(()))
            .unwrap();
        assert!(
            store
                .history("operator")
                .next()
                .unwrap()
                .inclusion
                .is_none()
        );
        assert!(matches!(
            stop(&mut store, node),
            Ok(recovery::Stop::Busy(_))
        ));
        drop(store);

        node.fixture_advance(deadline.heights.b + 24, [77; 32])
            .unwrap();
        let mut store = Obligations::open(&data).unwrap();
        assert!(matches!(
            stop(&mut store, node),
            Ok(recovery::Stop::Accepted)
        ));
        let history = store.history("operator").next().unwrap();
        assert!(history.progress == Progress::Settled);
        assert_eq!(history.settlement.unwrap().height, deadline.heights.b);
    });
}
