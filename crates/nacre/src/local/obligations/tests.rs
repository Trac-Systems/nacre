use std::{
    fs,
    os::unix::{fs::PermissionsExt, process::ExitStatusExt},
    process::Command,
};

use rustix::process::{Signal, getpid, kill_process};

use super::*;
use crate::local::fixture_daemon::fixture::TempTree;
use crate::training::reveal::{Attempt, Journal, Review};

const MATERIAL: &[u8] = b"private opening and exact submission bytes";
const ID: Hash = [12; 32];
const ROOT: &str = "NACRE_C28_CRASH_ROOT";
const AT_STEP: &str = "NACRE_C28_CRASH_STEP";
const ACTION: &str = "NACRE_C28_CRASH_ACTION";

fn record() -> Record {
    Record {
        principal: "operator".into(),
        history: HistoryEntry {
            enrollment: Enrollment {
                id: ID,
                submission: [34; 32],
                kind: Kind::Exam,
                at: At {
                    network: 1,
                    fork: 0,
                    height: 7,
                    block_id: [56; 32],
                },
            },
            assignment: None,
            progress: Progress::Prepared,
            inclusion: None,
            settlement: None,
        },
        attempted: false,
        disclosures: Vec::new(),
        disclosure_proofs: Vec::new(),
        edit_outcome: None,
        exam_expires: None,
        safety: None,
        scheduled_opening: None,
    }
}

#[test]
fn edit_duty_sealing_and_reopen_use_current_memory_cap() {
    let tree = TempTree::new();
    let data = Root::approve_data(tree.0.to_str().unwrap()).unwrap();
    let contributor = data.create_dir("contributor").unwrap();
    let material = vec![3; 600_000];
    let mut saved = record();
    saved.history.enrollment.kind = Kind::Edit;
    let mut store = Obligations::open(&data).unwrap();
    private::replace(&contributor, "control.json", br#"{"max_memory_gb":0.016}"#).unwrap();
    {
        let _copy = private::reserve_edit_memory(15_600_000, None).unwrap();
        assert_eq!(
            store.write(saved.clone(), &material),
            Err(Code::LimitExceeded)
        );
    }
    private::replace(&contributor, "control.json", b"{}").unwrap();
    store.write(saved, &material).unwrap();
    private::replace(&contributor, "control.json", br#"{"max_memory_gb":0.001}"#).unwrap();
    assert!(matches!(store.read(ID), Err(error) if error.kind() == io::ErrorKind::OutOfMemory));
}

#[test]
fn scheduled_exam_opening_survives_restart_and_is_available_only_in_window() {
    let tree = TempTree::new();
    let data = Root::approve_data(tree.0.to_str().unwrap()).unwrap();
    let mut store = Obligations::open(&data).unwrap();
    let mut saved = record();
    saved.exam_expires = Some(8);
    store.write(saved, MATERIAL).unwrap();
    let signed = b"exact signed opening";
    let opening = ScheduledOpening {
        at: record().history.enrollment.at,
        parent: ID,
        id: [19; 32],
        first: 12,
        last: 13,
        length: signed.len(),
    };
    store
        .retain_opening("operator", ID, opening, signed, 0)
        .unwrap();
    drop(store);

    let store = Obligations::open(&data).unwrap();
    assert_eq!(store.scheduled_openings(11).count(), 0);
    for height in 12..=13 {
        let [(id, rule)] = store
            .scheduled_openings(height)
            .collect::<Vec<_>>()
            .try_into()
            .unwrap_or_else(|_| panic!("missing opening"));
        assert_eq!(id, ID);
        assert_eq!(rule.at.height, 7);
        assert!(rule == opening);
        assert_eq!(store.signed_opening(id).unwrap().expose(), signed);
    }
    assert_eq!(store.scheduled_openings(14).count(), 0);
}

#[test]
fn draw_release_journal_keeps_exposure_after_reopen() {
    let tree = TempTree::new();
    let data = Root::approve_data(tree.0.to_str().unwrap()).unwrap();
    let mut store = Obligations::open(&data).unwrap();
    let mut saved = record();
    saved.history.enrollment.kind = Kind::Edit;
    saved.history.progress = Progress::Included;
    saved.history.assignment = Some(Assignment {
        at: saved.history.enrollment.at,
        deadline: Trial {
            heights: TrialHeights {
                r: 0,
                j: 0,
                a: 2,
                c: 3,
                s: 6,
                f: 9,
                b: 19,
            },
            anchor: [6; 32],
        },
    });
    saved.attempted = true;
    store.write(saved, MATERIAL).unwrap();
    let mut decision = reveal::Decision {
        review: Review {
            commit: ID,
            opening: [17; 32],
            author: [3; 32],
            seed: [4; 32],
            view: [5; 32],
            draw: [6; 32],
            input: [7; 32],
            payload: [8; 32],
            length: 10,
            signed_length: 20,
            signals: 0,
            landing: 19,
            expected: Some([9; 32]),
            rebase: false,
        },
        attempt: Attempt {
            id: [10; 32],
            grant: [11; 32],
            job: [12; 32],
        },
        head: [13; 32],
        checked_through: 7,
    };
    assert!(matches!(
        store.disclosure_journal("operator", None).record(decision),
        Err(reveal::Error::Enrollment)
    ));
    decision.checked_through = 8;
    store
        .disclosure_journal("operator", Some([22; 32]))
        .record(decision)
        .unwrap();
    drop(store);

    let mut store = Obligations::open(&data).unwrap();
    assert!(store.disclosures("someone-else", ID).unwrap().is_empty());
    assert_eq!(
        store.disclosure_proof(ID, decision.review.opening),
        Some([22; 32])
    );
    assert_eq!(
        store
            .disclosure_journal("operator", None)
            .decisions(ID)
            .unwrap(),
        [decision]
    );
    assert!(matches!(
        store.disclosure_journal("operator", None).record(decision),
        Err(reveal::Error::Duplicate)
    ));
    let replacement = reveal::Decision {
        review: Review {
            opening: [24; 32],
            draw: [25; 32],
            input: [26; 32],
            ..decision.review
        },
        head: [27; 32],
        ..decision
    };
    store
        .disclosure_journal("operator", None)
        .record(replacement)
        .unwrap();
    let (saved, bytes) = store.read(ID).unwrap();
    assert_eq!(saved.disclosures, [decision, replacement]);
    assert_eq!(bytes.expose(), MATERIAL);
}

impl Obligations {
    pub(crate) fn write_startup_fixture_record(data: &Root) {
        Self::open(data).unwrap().write(record(), MATERIAL).unwrap();
    }

    pub(in crate::local) fn write_edit_outcome_fixture(
        &mut self,
        principal: &str,
        commit: Hash,
        at: At,
        measured: Option<MeasuredOutcome>,
    ) {
        let mut row = record();
        row.principal = principal.into();
        row.history.enrollment.id = commit;
        row.history.enrollment.kind = Kind::Edit;
        row.history.enrollment.at = at;
        row.history.inclusion = Some(at);
        row.edit_outcome = Some(EditOutcome {
            omitted_at: None,
            measured,
        });
        self.write(row, MATERIAL).unwrap();
    }
}

fn step_name(step: PublishStep) -> &'static str {
    match step {
        PublishStep::Opened => "opened",
        PublishStep::Written => "written",
        PublishStep::FileSynced => "file-synced",
        PublishStep::Renamed => "renamed",
        PublishStep::DirectorySynced => "directory-synced",
    }
}

fn crash_at(step: PublishStep) {
    if std::env::var(AT_STEP).as_deref() == Ok(step_name(step)) {
        kill_process(getpid(), Signal::KILL).unwrap();
        loop {
            std::thread::park();
        }
    }
}

#[test]
#[ignore = "subprocess entry point"]
fn obligation_publication_child() {
    let path = std::env::var_os(ROOT).unwrap();
    let data = Root::approve_data(path.to_str().unwrap()).unwrap();
    let action = std::env::var(ACTION).unwrap();
    if action == "key" {
        let _ = Obligations::open_inner(&data, crash_at).unwrap();
    } else {
        let mut store = Obligations::open(&data).unwrap();
        store.publish_hook = Some(Box::new(crash_at));
        let mut record = record();
        if action == "progress" {
            record.attempted = true;
            record.history.progress = Progress::TransmissionUncertain;
        } else if action == "settle" {
            record.history.progress = Progress::Settled;
        }
        store.write(record, MATERIAL).unwrap();
    }
    panic!("child passed the selected publication step");
}

#[test]
fn killed_publications_reopen_with_the_previous_or_complete_record() {
    for step in [
        PublishStep::Opened,
        PublishStep::Written,
        PublishStep::FileSynced,
        PublishStep::Renamed,
        PublishStep::DirectorySynced,
    ] {
        for action in ["key", "enroll", "progress", "settle"] {
            let tree = TempTree::new();
            let data = Root::approve_data(tree.0.to_str().unwrap()).unwrap();
            if action != "key" {
                let mut store = Obligations::open(&data).unwrap();
                if matches!(action, "progress" | "settle") {
                    store.write(record(), MATERIAL).unwrap();
                }
            }
            let exit = Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "local::obligations::tests::obligation_publication_child",
                    "--ignored",
                ])
                .env(ROOT, &tree.0)
                .env(AT_STEP, step_name(step))
                .env(ACTION, action)
                .output()
                .unwrap();
            assert_eq!(
                exit.status.signal(),
                Some(9),
                "{action} at {}: {exit:?}",
                step_name(step)
            );

            let store = Obligations::open(&data).unwrap();
            let published = matches!(step, PublishStep::Renamed | PublishStep::DirectorySynced);
            let present =
                matches!(action, "progress" | "settle") || (action == "enroll" && published);
            let settled = action == "settle" && published;
            assert_eq!(store.has_pending(), present && !settled);
            assert!(!tree.0.join("obligations").join(STAGING).exists());
            assert!(store.nearest().is_none());
            assert_eq!(store.history("operator").count(), usize::from(present));
            assert_eq!(store.history("someone-else").count(), 0);
            if present {
                let (saved, bytes) = store.read(ID).unwrap();
                assert_eq!(bytes.expose(), MATERIAL);
                assert_eq!(saved.history.progress == Progress::Settled, settled);
                assert_eq!(
                    saved.attempted,
                    action == "progress" && published,
                    "{action} at {}",
                    step_name(step)
                );
                let projection = serde_json::to_string(&saved.history).unwrap();
                assert!(!projection.contains("private opening"));
                assert!(!projection.contains("operator"));
            }
        }
    }
}

#[test]
fn handoff_files_are_private_and_reject_a_missing_key_or_modified_history() {
    let tree = TempTree::new();
    let data = Root::approve_data(tree.0.to_str().unwrap()).unwrap();
    let mut store = Obligations::open(&data).unwrap();
    store.write(record(), MATERIAL).unwrap();
    drop(store);
    assert!(data.open_read("obligations/key").is_err());
    let dir = tree.0.join("obligations");
    let key = dir.join(KEY);
    let file = dir.join(blake3::Hash::from_bytes(ID).to_hex().as_str());
    for path in [&key, &file] {
        assert_eq!(
            fs::metadata(path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    let raw = fs::read(&file).unwrap();
    assert!(!raw.windows(MATERIAL.len()).any(|part| part == MATERIAL));
    let mut edited = raw.clone();
    let pos = edited
        .windows(b"prepared".len())
        .position(|field| field == b"prepared")
        .unwrap();
    edited[pos] = b'x';
    fs::write(&file, edited).unwrap();
    assert!(matches!(
        Obligations::open(&data),
        Err(Failure::Interface(Code::Unverified))
    ));
    fs::write(&file, raw).unwrap();
    fs::remove_file(&key).unwrap();
    assert!(matches!(
        Obligations::open(&data),
        Err(Failure::Interface(Code::MissingData))
    ));
    assert!(!key.exists());
}

#[test]
fn restart_restores_open_deadline() {
    let tree = TempTree::new();
    let data = Root::approve_data(tree.0.to_str().unwrap()).unwrap();
    let mut store = Obligations::open(&data).unwrap();
    let mut saved = record();
    saved.history.enrollment.kind = Kind::Safety;
    saved.history.progress = Progress::Included;
    saved.history.inclusion = Some(At {
        height: 202,
        block_id: [96; 32],
        ..saved.history.enrollment.at
    });
    saved.attempted = true;
    saved.safety = Some(SafetyDeadline {
        reporter: [93; 32],
        target: [94; 32],
        review_cutoff: 2216,
        valid_until: Some(202),
        commitment: None,
        opening: None,
    });
    store.write(saved, MATERIAL).unwrap();
    drop(store);

    let store = Obligations::open(&data).unwrap();
    assert!(store.has_pending());
    assert_eq!(store.safety_deadline(ID), Some(234));
    let (history, deadline) = store.safety_filings("operator", [93; 32]).next().unwrap();
    assert_eq!(history.enrollment.id, ID);
    assert_eq!(deadline.review_cutoff, 2216);
    assert_eq!(SafetyDeadline::expires(history.inclusion), Some(235));
    assert!(store.safety_filings("other", [93; 32]).next().is_none());
    assert!(store.safety_filings("operator", [95; 32]).next().is_none());
    store
        .review("operator", ID, |_, material| {
            assert_eq!(material, MATERIAL);
            Ok(())
        })
        .unwrap();
}

#[test]
fn a_reopened_edit_duty_checks_its_declared_material_length() {
    let tree = TempTree::new();
    let data = Root::approve_data(tree.0.to_str().unwrap()).unwrap();
    let mut store = Obligations::open(&data).unwrap();
    let mut saved = record();
    saved.history.enrollment.kind = Kind::Edit;
    let length = 100_145_791;
    let expected = crate::training::commit::protected_length(length).unwrap();
    let mut material = vec![3; expected as usize];
    material[32..40].copy_from_slice(&length.to_le_bytes());
    store.write(saved, &material).unwrap();
    drop(material);
    drop(store);

    let store = Obligations::open(&data).unwrap();
    assert_eq!(
        store.review_edit("operator", ID, length, |_, material| Ok(material.len())),
        Ok(100_145_831),
    );
    for different in [length - 1, length + 1] {
        assert_eq!(
            store.review_edit("operator", ID, different, |_, _| unreachable!()),
            Err::<(), _>(Code::Unverified)
        );
    }
}
