use std::process::Command;

use super::*;
use crate::local::journal::storage::{TestTree, kill_at_marker, pause_for_kill};
use nacre_host::windows::commit::{Barrier, Operation};

const ID: Hash = [12; 32];
const MATERIAL: &[u8] = b"private opening and exact submission bytes";
const ROOT: &str = "NACRE_STATE_CRASH_ROOT";
const STOP: &str = "NACRE_STATE_CRASH_STOP";
const ACTION: &str = "NACRE_STATE_CRASH_ACTION";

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

impl Obligations {
    /// The measured edit outcome the release suite reads, as on Unix.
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

#[test]
#[ignore = "subprocess entry point"]
fn obligation_publication_child() {
    let path = std::env::var(ROOT).unwrap();
    let data = Root::approve_data(&path).unwrap();
    let stop = std::env::var(STOP).unwrap();
    let action = std::env::var(ACTION).unwrap();
    let stop_at = move |step| {
        if stop == format!("{step:?}") {
            pause_for_kill(&format!("Reached publication barrier {stop}"));
        }
    };
    if matches!(action.as_str(), "key" | "recover") {
        Obligations::open_inner(&data, stop_at).unwrap();
    } else {
        let mut store = Obligations::open(&data).unwrap();
        store.publish_hook = Some(Box::new(stop_at));
        let mut next = record();
        if action == "progress" {
            next.attempted = true;
            next.history.progress = Progress::TransmissionUncertain;
        } else if action == "settle" {
            next.history.progress = Progress::Settled;
        }
        store.write(next, MATERIAL).unwrap();
    }
    panic!("child passed the selected publication step");
}

#[test]
fn killed_publications_reopen_with_the_previous_or_complete_record() {
    for operation in [
        Operation::BootstrapDirectory,
        Operation::BootstrapSlot,
        Operation::BootstrapFlush,
    ] {
        for step in [Barrier::Before(operation), Barrier::After(operation)] {
            let tree = TestTree::new();
            let data = tree.root();
            kill_child(&tree, step, "key");
            assert!(
                Obligations::open(&data)
                    .unwrap()
                    .history("operator")
                    .next()
                    .is_none()
            );
        }
    }
    for operation in [
        Operation::AcquireLease,
        Operation::CreateStage,
        Operation::WriteStage,
        Operation::FlushStage,
        Operation::ResetSlot,
        Operation::WriteHeader,
        Operation::WritePayload,
        Operation::WriteIntent,
        Operation::FlushIntent,
        Operation::Rename,
        Operation::PinCurrent,
        Operation::WriteCompletion,
        Operation::FlushCompletion,
        Operation::VerifyCurrent,
        Operation::MarkClean,
    ] {
        for step in [Barrier::Before(operation), Barrier::After(operation)] {
            for action in ["key", "enroll", "progress", "settle"] {
                let tree = TestTree::new();
                let data = tree.root();
                if action != "key" {
                    let mut store = Obligations::open(&data).unwrap();
                    if matches!(action, "progress" | "settle") {
                        store.write(record(), MATERIAL).unwrap();
                    }
                }
                kill_child(&tree, step, action);
                let verify = |store: &Obligations| {
                    let mut history = store.history("operator");
                    if let Some(first) = history.next() {
                        assert_ne!(action, "key");
                        let (saved, bytes) = store.read(ID).unwrap();
                        assert!(first == &saved.history);
                        assert_eq!(bytes.expose(), MATERIAL);
                        assert_eq!(
                            saved.attempted,
                            saved.history.progress == Progress::TransmissionUncertain
                        );
                        assert!(history.next().is_none());
                        assert_eq!(
                            store.has_pending(),
                            saved.history.progress != Progress::Settled
                        );
                        Some((saved.attempted, saved.history.progress == Progress::Settled))
                    } else {
                        assert!(!matches!(action, "progress" | "settle"));
                        assert!(!store.has_pending());
                        None
                    }
                };
                let store = Obligations::open(&data).unwrap();
                let previous = verify(&store);
                let installed = matches!(
                    step,
                    Barrier::After(Operation::FlushIntent)
                        | Barrier::Before(Operation::Rename)
                        | Barrier::After(Operation::Rename)
                        | Barrier::Before(Operation::PinCurrent)
                        | Barrier::After(Operation::PinCurrent)
                        | Barrier::Before(Operation::WriteCompletion)
                        | Barrier::After(Operation::WriteCompletion)
                        | Barrier::Before(Operation::FlushCompletion)
                        | Barrier::After(Operation::FlushCompletion)
                        | Barrier::Before(Operation::VerifyCurrent)
                        | Barrier::After(Operation::VerifyCurrent)
                        | Barrier::Before(Operation::MarkClean)
                        | Barrier::After(Operation::MarkClean)
                );
                if installed {
                    match action {
                        "enroll" => assert_eq!(previous, Some((false, false))),
                        "progress" => assert_eq!(previous, Some((true, false))),
                        "settle" => assert_eq!(previous, Some((false, true))),
                        _ => {}
                    }
                }
                drop(store);
                assert_eq!(previous, verify(&Obligations::open(&data).unwrap()));
            }
        }
    }
}

fn kill_child(tree: &TestTree, step: Barrier, action: &str) {
    kill_at_marker(
        Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "local::obligations::tests::obligation_publication_child",
                "--ignored",
                "--nocapture",
            ])
            .env(ROOT, &tree.0)
            .env(STOP, format!("{step:?}"))
            .env(ACTION, action),
        &format!("Reached publication barrier {step:?}"),
    );
}

#[test]
fn exclusive_obligation_writer_releases_on_drop() {
    let tree = TestTree::new();
    let root = tree.root();
    let mut store = Obligations::open(&root).unwrap();
    assert!(matches!(
        Obligations::open_inner(&root, |_| {}),
        Err(error) if error.kind() == io::ErrorKind::WouldBlock
    ));
    let mut next = record();
    next.attempted = true;
    next.history.progress = Progress::TransmissionUncertain;
    store.write(next, MATERIAL).unwrap();
    drop(store);
    let store = Obligations::open(&root).unwrap();
    assert!(store.read(ID).unwrap().0.attempted);
}

#[test]
fn approval_is_consumed_before_start_and_cannot_repeat_after_restart() {
    use crate::local::jobs::test_node::open_node;
    use nacre_order::node::Select;

    let tree = TestTree::new();
    let data = tree.root();
    let node = open_node(&tree.0.join("chain"));
    let pin = node.read(Select::Head).unwrap();
    let mut store = Obligations::open(&data).unwrap();
    let mut enrollment = record().history.enrollment;
    enrollment.at = pin.at();
    store
        .prepare("operator", &pin, enrollment, None, MATERIAL)
        .unwrap();
    // The effect reports an ambiguous result. Its admission must remain
    // consumed so the owner can review the original bytes without resending.
    assert_eq!(
        store.transmit(
            "operator",
            &pin,
            ID,
            |_| Ok(()),
            |bytes| {
                assert_eq!(bytes, MATERIAL);
                Err::<(), _>(Code::Unavailable)
            }
        ),
        Err(Code::Unavailable)
    );
    drop(store);
    let mut store = Obligations::open(&data).unwrap();
    assert_eq!(
        store.transmit::<_, ()>(
            "operator",
            &pin,
            ID,
            |_| panic!("already approved"),
            |_| panic!("second start")
        ),
        Err(Code::Busy)
    );
    store
        .review("operator", ID, |history, bytes| {
            assert!(history.progress == Progress::TransmissionUncertain);
            assert_eq!(bytes, MATERIAL);
            Ok(())
        })
        .unwrap();
}

#[test]
fn recovery_can_be_killed_while_cleaning_or_replaying_a_stage() {
    for operation in [
        Operation::CleanStage,
        Operation::RecoveryFlushIntent,
        Operation::ReplayRename,
    ] {
        for step in [Barrier::Before(operation), Barrier::After(operation)] {
            let tree = TestTree::new();
            let data = tree.root();
            drop(Obligations::open(&data).unwrap());
            let cut = if operation == Operation::CleanStage {
                Operation::WriteStage
            } else {
                Operation::FlushIntent
            };
            kill_child(&tree, Barrier::After(cut), "enroll");
            kill_child(&tree, step, "recover");
            for _ in 0..2 {
                let store = Obligations::open(&data).unwrap();
                if operation == Operation::CleanStage {
                    assert!(store.history("operator").next().is_none());
                } else {
                    let (saved, bytes) = store.read(ID).unwrap();
                    assert!(saved.history.progress == Progress::Prepared);
                    assert_eq!(bytes.expose(), MATERIAL);
                }
            }
        }
    }
}
