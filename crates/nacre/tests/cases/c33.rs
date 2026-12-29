use serde_json::Value;

use super::{
    Case, Key, Outcome,
    clients::Fixture,
    matrix::{model_jobs, op26, op52, op54},
};

pub(super) const CASES: &[Case] = &[
    Case {
        name: "release_identity",
        covers: &[
            Key::Operation("model/info"),
            Key::Operation("model/versions"),
            Key::Operation("model/diff"),
        ],
        run: release_identity,
    },
    Case {
        name: "model_job_clients",
        covers: &[
            Key::Operation("model/follow"),
            Key::Operation("model/pull"),
            Key::Operation("model/update"),
            Key::Operation("model/verify"),
        ],
        run: model_job_clients,
    },
    Case {
        name: "checked_diagnostics",
        covers: &[
            Key::Operation("work/behavior-map"),
            Key::Operation("work/loss-map"),
            Key::Operation("work/probes"),
            Key::Operation("work/regions"),
        ],
        run: checked_diagnostics,
    },
    Case {
        name: "build_to_check",
        covers: &[Key::Operation("work/check-local")],
        run: build_to_check,
    },
];

fn outcome(exercised: bool) -> Outcome {
    if exercised {
        Outcome::Passed
    } else {
        Outcome::BindSkipped
    }
}

fn release_identity(fixture: &mut Fixture<'_>, _: &Value) -> Outcome {
    outcome(op26::release_identity(fixture))
}

fn model_job_clients(fixture: &mut Fixture<'_>, _: &Value) -> Outcome {
    outcome(model_jobs::model_job_clients(fixture))
}

fn checked_diagnostics(fixture: &mut Fixture<'_>, _: &Value) -> Outcome {
    outcome(op52::checked_diagnostics(fixture))
}

fn build_to_check(fixture: &mut Fixture<'_>, _: &Value) -> Outcome {
    outcome(op54::build_to_check(fixture))
}
