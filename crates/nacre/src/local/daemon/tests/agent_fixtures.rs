//! Reviewed fixture agent jobs on the daemon's own node.
//! `jobs/cancel` drains a running group like `work/agent-stop`. A
//! drain past its grace period ends the job once its group is empty.
//! A group a previous node left keeps fixture starts off until it is
//! drained.

use std::{
    fs,
    io::Write,
    os::unix::{
        fs::{DirBuilderExt, OpenOptionsExt},
        process::CommandExt,
    },
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};

use serde_json::{Value, json};

use super::{
    fixture,
    training::{dispatch, training_daemon_with},
    training_input,
};
use crate::local::{admit::Admission, daemon::Node, launcher::Launcher};

const SCOPE: &[&str] = &[
    "jobs/cancel",
    "jobs/status",
    "work/agent-start",
    "work/agent-status",
    "work/agent-stop",
];
const ELAPSED_MS: u64 = 60_000;

/// Starts one child and waits for it.
const WAITING: &[u8] =
    b"#!/bin/sh\nsleep 600 &\necho \"$$ $!\" > pids.next\nmv pids.next pids\nwait\n";
/// Exits successfully once `go` exists in its scratch directory.
const GATED: &[u8] = b"#!/bin/sh\necho \"$$ $$\" > pids.next\nmv pids.next pids\n\
    while [ ! -e go ]; do sleep 0.05; done\nexit 0\n";

fn private_file(path: &Path, bytes: &[u8]) {
    fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
        .unwrap()
        .write_all(bytes)
        .unwrap();
}

fn hex(id: [u8; 32]) -> String {
    blake3::Hash::from_bytes(id).to_hex().to_string()
}

/// Two one-slot profiles for `operator` and room in its work grant for
/// ten whole runs.
fn profiles(training: &Path) {
    let policy = training.join("policy.json");
    let mut written: Value = serde_json::from_slice(&fs::read(&policy).unwrap()).unwrap();
    written["grants"][0]["device_millis"] = json!(10 * ELAPSED_MS);
    private_file(&policy, written.to_string().as_bytes());
    let mut listed = Vec::new();
    for (label, image) in [("waiting", WAITING), ("gated", GATED)] {
        let digest = *blake3::hash(image).as_bytes();
        private_file(
            &training.join(format!("profile-{}.bin", hex(digest))),
            image,
        );
        listed.push(json!({
            "label":label,"principals":["operator"],"image":digest,"bytes":image.len(),
            "elapsed_ms":ELAPSED_MS,"drain_ms":2000,"jobs":1,"processes":8,
            "rss":1u64 << 30,"scratch":65536,
        }));
    }
    private_file(
        &training.join("profiles.json"),
        json!({"version":1,"profiles":listed})
            .to_string()
            .as_bytes(),
    );
}

struct Daemon {
    admission: std::sync::Arc<Admission<Node>>,
    bearer: String,
    account: [u8; 32],
    runs: PathBuf,
}

impl Daemon {
    fn open(launcher: &Launcher, prepare: impl FnOnce(&Path)) -> Self {
        let (admission, bearer, terms, _) = training_daemon_with(launcher, SCOPE, |training| {
            profiles(training);
            prepare(training);
        });
        Self {
            admission,
            bearer,
            account: terms.work_account,
            runs: launcher.data_path().join("training/agents"),
        }
    }

    fn post(&self, operation: &str, input: Value) -> Value {
        dispatch(&self.admission, &self.bearer, operation, input)
    }

    fn start(&self, profile: &str) -> Value {
        let mut agent = training_input::agent(self.account);
        agent["profile"] = json!(profile);
        self.post("work/agent-start", json!({"agent":agent}))
    }

    fn started(&self, profile: &str) -> String {
        let started = self.start(profile);
        let id = started["data"]["job_id"].as_str();
        id.unwrap_or_else(|| panic!("{started}")).to_owned()
    }

    fn state(&self, operation: &str, job: &str) -> Value {
        let reply = self.post(operation, json!({"job_id":job}));
        assert_eq!(reply["ok"], true, "{operation}: {reply}");
        reply["data"]["state"].clone()
    }

    /// The run's leader and child once the fixture has recorded them.
    fn pids(&self, job: &str) -> [i32; 2] {
        let path = self.runs.join(job).join("scratch/pids");
        let until = Instant::now() + Duration::from_secs(60);
        loop {
            if let Ok(text) = fs::read_to_string(&path) {
                let pids: Vec<i32> = text
                    .split_whitespace()
                    .map(|p| p.parse().unwrap())
                    .collect();
                return pids.try_into().unwrap();
            }
            assert!(Instant::now() < until, "fixture {job} never started");
            thread::sleep(Duration::from_millis(20));
        }
    }
}

fn alive(pid: i32) -> bool {
    rustix::process::test_kill_process(rustix::process::Pid::from_raw(pid).unwrap()).is_ok()
}

/// A process this test leads and reaps only when told, so it stays a group
/// member after it is killed.
fn unreaped(group: i32) -> Child {
    Command::new("/bin/sleep")
        .arg("600")
        .process_group(group)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap()
}

/// The generic cancellation ends a running fixture's whole group,
/// removes its run and frees its slot before it replies.
#[test]
fn agent_fixture_generic_cancel() {
    let (_tree, launcher) = fixture();
    let daemon = Daemon::open(&launcher, |_| {});
    let job = daemon.started("waiting");
    let [leader, child] = daemon.pids(&job);
    assert_eq!(daemon.state("jobs/status", &job), "running");

    let cancelled = daemon.post("jobs/cancel", json!({"job_id":job}));
    assert_eq!(cancelled, json!({"ok":true,"data":{"accepted":true}}));
    assert!(
        !alive(leader) && !alive(child),
        "the cancelled group still runs"
    );
    assert!(!daemon.runs.join(&job).exists());
    assert_eq!(daemon.state("jobs/status", &job), "cancelled");
    assert_eq!(daemon.state("work/agent-status", &job), "cancelled");

    // The only slot is free again and the stop has nothing left to end.
    let next = daemon.started("waiting");
    let stopped = daemon.post("work/agent-stop", json!({"job_id":next}));
    assert_eq!(stopped["data"]["accepted"], true, "{stopped}");
    let again = daemon.post("work/agent-stop", json!({"job_id":job}));
    assert_eq!(again["data"]["accepted"], false, "{again}");
}

/// A drain that outlasts its grace period keeps the job running and
/// its slot held. Once the group is empty the job fails once and the slot
/// is free.
#[test]
fn agent_fixture_late_drain() {
    let (_tree, launcher) = fixture();
    let daemon = Daemon::open(&launcher, |_| {});
    let job = daemon.started("gated");
    let [leader, _] = daemon.pids(&job);
    let mut member = unreaped(leader);
    fs::write(daemon.runs.join(&job).join("scratch/go"), b"").unwrap();

    // The leader exits and a poll drains the group, reaping the leader. The
    // drain cannot empty the group while this test keeps the killed member
    // unreaped.
    let until = Instant::now() + Duration::from_secs(60);
    loop {
        let polled = daemon.post("work/agent-status", json!({"job_id":job}));
        let members = nacre_host::group::members(leader).unwrap().unwrap();
        if !members.contains(&leader) {
            assert_eq!(members, [member.id() as i32]);
            break;
        }
        assert!(
            Instant::now() < until,
            "the gated run never drained: {polled}"
        );
        thread::sleep(Duration::from_millis(20));
    }
    for _ in 0..3 {
        assert_eq!(daemon.state("work/agent-status", &job), "running");
        assert_eq!(daemon.state("jobs/status", &job), "running");
    }
    let held = daemon.start("gated");
    assert_eq!(held["error"]["code"], "limit-exceeded", "{held}");
    assert!(daemon.runs.join(&job).exists());

    member.wait().unwrap();
    let until = Instant::now() + Duration::from_secs(60);
    let failed = loop {
        let reply = daemon.post("work/agent-status", json!({"job_id":job}));
        if reply["data"]["state"] == "failed" || Instant::now() > until {
            break reply;
        }
        thread::sleep(Duration::from_millis(50));
    };
    assert_eq!(failed["data"]["state"], "failed", "{failed}");
    assert_eq!(daemon.state("jobs/status", &job), "failed");
    assert!(!daemon.runs.join(&job).exists());

    let next = daemon.started("gated");
    fs::write(daemon.runs.join(&next).join("scratch/go"), b"").unwrap();
    let until = Instant::now() + Duration::from_secs(60);
    let complete = loop {
        let state = daemon.state("work/agent-status", &next);
        if state != "running" || Instant::now() > until {
            break state;
        }
        thread::sleep(Duration::from_millis(50));
    };
    assert_eq!(complete, "complete");
}

/// A recorded group that is still present after the grace period
/// keeps its record, and fixture starts are refused until it is drained.
#[test]
fn agent_fixture_recovery_waits() {
    let (_tree, launcher) = fixture();
    let mut leader = unreaped(0);
    let pgid = leader.id() as i32;
    let started = nacre_host::group::identity(pgid).unwrap().started;
    let run = launcher
        .data_path()
        .join("training/agents")
        .join(hex([0x5a; 32]));
    let daemon = Daemon::open(&launcher, |training| {
        let mut directory = fs::DirBuilder::new();
        directory.mode(0o700);
        directory.create(training.join("agents")).unwrap();
        directory.create(&run).unwrap();
        let record = json!({"pgid":pgid,"started":[started.0, started.1]});
        private_file(&run.join("group.json"), record.to_string().as_bytes());
    });

    // Recovery killed the group, but its leader is not reaped yet.
    for _ in 0..2 {
        let refused = daemon.start("waiting");
        assert_eq!(refused["error"]["code"], "unavailable", "{refused}");
        assert!(run.join("group.json").exists());
    }
    // Reaping the killed leader empties the group.
    assert!(
        leader.try_wait().unwrap().is_some(),
        "recovery left the group"
    );

    let job = daemon.started("waiting");
    assert!(!run.exists());
    let [first, child] = daemon.pids(&job);
    let stopped = daemon.post("work/agent-stop", json!({"job_id":job}));
    assert_eq!(stopped["data"]["accepted"], true, "{stopped}");
    assert!(!alive(first) && !alive(child));
}
