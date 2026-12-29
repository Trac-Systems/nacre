// The shared daemon and attach helpers. The Unix stop suite, which also
// includes this fixture, exports them itself.
#[cfg(windows)]
pub(super) use super::harness::{attach, daemon};

#[test]
#[ignore = "Stop fixture subprocess entry point"]
fn stop_fixture_child() {
    use nacre_order::node::Select;

    use super::super::{Headroom, Launcher, Options, object, open};
    use crate::local::{
        obligations::{Assignment, Enrollment, Kind, Observation},
        roots::Root,
    };

    const EXAM: [u8; 32] = [1; 32];
    const OPENING: &[u8] = b"private exam opening";
    let phase = match std::env::var("NACRE_C28_SEED") {
        Ok(phase) => phase,
        Err(std::env::VarError::NotPresent) => return,
        Err(error) => panic!("read stop fixture action: {error}"),
    };
    let root = std::env::current_dir().unwrap();
    let config = Root::test_approved(&root.join("account").join(".nacre"));
    // A fresh install uses the account data root.
    let data = std::env::var_os("NACRE_C28_DATA").map_or_else(|| root.join("data"), Into::into);
    let launcher = Launcher::from_config(&config, &data).unwrap();
    let (mut node, _lock) = open(
        &launcher,
        &Options::from_fields(&object([])).unwrap(),
        &Headroom(u128::MAX),
    )
    .unwrap();
    let pin = node.0.read(Select::Head).unwrap();
    let principal = "fixture-operator";
    match phase.as_str() {
        "prepare" => node.5.prepare(
            principal,
            &pin,
            Enrollment {
                id: EXAM,
                submission: [11; 32],
                kind: Kind::Exam,
                at: pin.at(),
            },
            None,
            OPENING,
        ),
        "assign" => node.5.observe(
            principal,
            &pin,
            EXAM,
            Observation::Assigned(Assignment {
                at: pin.at(),
                deadline: pin.trial(1).unwrap(),
            }),
        ),
        "settle" => node.5.discard_unsent(principal, EXAM),
        _ => panic!("unknown stop fixture action"),
    }
    .unwrap();
}
