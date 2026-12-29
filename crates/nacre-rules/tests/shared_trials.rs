use nacre_codec::{Hash, decode_exact, h_fixture_unchecked};
use nacre_rules::trials::{
    ExamAttempts, RevealBinding, RevealCore, TrainingContext, TrialDraw, TrialError,
    TrialParameters, check_parent_landing, hiding_preimage, verify_trial_draw,
};

const PARAMS: TrialParameters = TrialParameters {
    blocks: 18,
    register_blocks: 2,
    exam_delay: 2,
    burial: 2,
};
const U: Hash = [0x11; 32];
const V: Hash = [0x12; 32];
const X: Hash = [0x21; 32];
const Y: Hash = [0x22; 32];

#[test]
fn staggered_openings_burial_and_transitions() {
    assert_eq!(TrialParameters::default(), PARAMS);
    for a in 1..=144 {
        let trial = PARAMS.opening(a).unwrap();
        assert_eq!(
            (
                trial.close,
                trial.draw_input,
                trial.buried,
                trial.first_use,
                trial.landing
            ),
            (a + 1, a + 4, a + 6, a + 7, a + 17)
        );
        assert!(trial.registers(a) && trial.registers(a + 1));
        assert!(!trial.registers(a - 1) && !trial.registers(a + 2));
        assert!(trial.opens_seals(a + 2) && trial.opens_seals(a + 3));
        assert!(!trial.opens_seals(a + 1) && !trial.opens_seals(a + 4));
        assert_eq!(PARAMS.due(trial.landing, 0).unwrap(), Some(trial));
        assert_eq!(PARAMS.trial_number(trial, 0).unwrap(), (a - 1) / 18);
    }
    assert_eq!(PARAMS.due(17, 0), Ok(None));
    assert_eq!(PARAMS.due(18, 18), Ok(None));
    assert_eq!(PARAMS.due(35, 18), Ok(None));
    assert_eq!(PARAMS.due(36, 18).unwrap().unwrap().start, 19);
    assert_eq!(PARAMS.opening(u64::MAX - 16), Err(TrialError::Schedule));
    assert_eq!(PARAMS.opening(101).unwrap().landing, 118);
    assert_eq!(PARAMS.opening(119).unwrap().landing, 136);
    assert_eq!(
        (1..=144)
            .filter(|&h| PARAMS.due(h, 0).unwrap().is_some())
            .count(),
        127
    );
    assert_eq!(86_400 / 600 / PARAMS.blocks, 8);
    assert_eq!(1024u64 * 16_777_216, 17_179_869_184);
}

#[test]
fn v6_draw_binding_and_reveal_wire() {
    let heights = PARAMS.opening(1).unwrap();
    let context = TrainingContext {
        net: (4, 0),
        anchor: [1; 32],
        start: 1,
        trial: 0,
    };
    let claim = TrialDraw {
        context,
        input_height: 5,
        input_block: [5; 32],
        seed: [6; 32],
        view: [7; 32],
        draw: [8; 32],
    };
    let check = |checked, input, claim: TrialDraw, seed, derived| {
        verify_trial_draw(
            heights,
            context,
            checked,
            input,
            claim,
            |net, height, block| {
                assert_eq!((net, height, block), ((4, 0), 5, [5; 32]));
                Ok(seed)
            },
            |_| Ok(derived),
        )
    };
    assert_eq!(
        check(6, Some([5; 32]), claim, [6; 32], ([7; 32], [8; 32])),
        Err(TrialError::Pending)
    );
    assert_eq!(
        check(7, None, claim, [6; 32], ([7; 32], [8; 32])),
        Err(TrialError::Pending)
    );
    assert_eq!(
        check(7, Some([5; 32]), claim, [6; 32], ([7; 32], [8; 32])),
        Ok(())
    );
    assert_eq!(
        check(7, Some([5; 32]), claim, [0; 32], ([7; 32], [8; 32])),
        Err(TrialError::Delay)
    );
    assert_eq!(
        check(7, Some([0; 32]), claim, [6; 32], ([7; 32], [8; 32])),
        Err(TrialError::Draw)
    );
    assert_eq!(
        check(7, Some([5; 32]), claim, [6; 32], ([0; 32], [8; 32])),
        Err(TrialError::Draw)
    );

    let reveal = RevealCore {
        context,
        commit: U,
        author: [9; 32],
        draw: claim.draw,
        salt: [11; 32],
        payload: [10; 32],
        length: 76,
        signals: 0,
    };
    let hide = |data: &[u8]| h_fixture_unchecked("commit-hide", data);
    let binding = RevealBinding {
        context,
        commit: U,
        author: [9; 32],
        hidden: hide(&hiding_preimage(
            context,
            reveal.author,
            reveal.salt,
            reveal.payload,
        )),
        declaration_matches: true,
        actual_payload: [10; 32],
        actual_length: 76,
    };
    assert_eq!(reveal.check(binding, claim, claim.draw), Ok(()));
    let new_draw = TrialDraw {
        draw: [15; 32],
        ..claim
    };
    assert_eq!(
        reveal.check(binding, new_draw, new_draw.draw),
        Err(TrialError::Draw)
    );
    assert_eq!(
        reveal.check(binding, claim, [15; 32]),
        Err(TrialError::Draw)
    );
    assert_eq!(
        reveal.check(
            RevealBinding {
                commit: V,
                ..binding
            },
            claim,
            claim.draw,
        ),
        Err(TrialError::Opening)
    );
    assert_eq!(
        reveal.check(
            RevealBinding {
                actual_length: 77,
                ..binding
            },
            claim,
            claim.draw,
        ),
        Err(TrialError::Opening)
    );
    assert_eq!(
        reveal.check(
            RevealBinding {
                actual_payload: [0; 32],
                ..binding
            },
            claim,
            claim.draw,
        ),
        Err(TrialError::Opening)
    );
    // A changed settlement parent alone is outside the draw binding.
    assert_eq!(reveal.check(binding, claim, claim.draw), Ok(()));

    let mut wire = reveal.wire();
    assert_eq!(wire.len(), 230);
    assert_eq!(&wire[58..90], &U);
    assert_eq!(&wire[122..154], &claim.draw);
    assert_eq!(decode_exact::<RevealCore>(&wire).unwrap(), reveal);
    assert!(decode_exact::<RevealCore>(&wire[..229]).is_err());
    let mut witness = vec![0];
    witness.resize(3374, 0);
    let authority = 1 + 4 + witness.len();
    assert_eq!(
        (
            authority,
            wire.len() + 2 + authority,
            wire.len() + 2 + authority + 1986
        ),
        (3379, 3611, 5597)
    );
    for version in [3, 4, 5] {
        wire[0] = version;
        assert!(decode_exact::<RevealCore>(&wire).is_err());
    }
}

#[test]
fn three_group_path_omission_reorg_and_competing_children() {
    let check = |start, position, model, last_structure, expected| {
        check_parent_landing(
            PARAMS.opening(start).unwrap(),
            position,
            model,
            last_structure,
            expected,
        )
    };
    assert_eq!(check(1, 0, X, 0, Some(X)), Ok(()));
    assert_eq!(check(2, 0, X, 0, Some(X)), Ok(()));
    assert_eq!(check(2, 0, Y, 0, Some(X)), Err(TrialError::ParentResult));
    assert_eq!(check(3, 0, Y, 0, Some(Y)), Ok(()));
    assert_eq!(check(3, 0, X, 0, Some(Y)), Err(TrialError::ParentResult));
    assert_eq!(check(3, 1, Y, 0, Some(Y)), Err(TrialError::ParentPosition));
    assert_eq!(check(3, 1, Y, 0, None), Ok(()));
    assert_eq!(check(3, 0, Y, 18, Some(Y)), Err(TrialError::StaleStructure));
    assert_eq!(check(19, 0, Y, 18, None), Ok(()));
}

#[test]
fn outstanding_chain_stops_at_first_due_pair() {
    for start in 2..=18 {
        let heights = PARAMS.opening(start).unwrap();
        assert_eq!(
            check_parent_landing(heights, 0, X, 0, Some(Y)),
            Err(TrialError::ParentResult)
        );
        assert_eq!(check_parent_landing(heights, 0, Y, 0, Some(Y)), Ok(()));
    }
    let fresh = PARAMS.opening(19).unwrap();
    assert_eq!(fresh.landing, 36);
    assert_eq!(check_parent_landing(fresh, 0, X, 0, None), Ok(()));
}

#[test]
fn exam_attempts_count_failed_actions_and_share_opens_across_windows() {
    let mut attempts = ExamAttempts::default();
    for _ in 0..4 {
        attempts = attempts.include(56, 100, 4, 32768, 131072).unwrap();
        attempts = attempts.include(57, 32768, 4, 32768, 131072).unwrap();
    }
    assert_eq!(
        (attempts.seals, attempts.opens, attempts.opening_bytes),
        (4, 4, 131072)
    );
    for tag in [56, 57] {
        assert_eq!(
            attempts.include(tag, 1, 4, 32768, 131072),
            Err(TrialError::ExamAttempts)
        );
    }
}
