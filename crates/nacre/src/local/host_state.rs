//! Private host publication for mining displays.

#[cfg(unix)]
use std::fs::File;
use std::io;

use nacre_codec::Hash;
#[cfg(unix)]
use rustix::fs::{self, FlockOperation};
use serde::{Deserialize, Serialize};

use super::{private, roots::Root};

const FILE: &str = "status-v1.json";
// One fixed-size configuration and observation, independent of chain size.
const MAX_BYTES: u64 = 4096;

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Snapshot {
    pub(super) payout: Hash,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    pub(super) configured: Option<Hash>,
    pub(super) activity: Activity,
}

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub(super) enum Activity {
    Stopped,
    Idle,
    IdleWarning(Warning),
    Candidate(Candidate),
}

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Candidate {
    pub(super) parent: Hash,
    #[serde(default)]
    pub(super) revision: Option<u64>,
    pub(super) template: Hash,
    pub(super) mode: Mode,
    pub(super) required: u128,
    pub(super) bond: u128,
    pub(super) usable_bond: u128,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    pub(super) return_height: Option<u64>,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    pub(super) warning: Option<Warning>,
}

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub(super) enum Mode {
    Rowless,
    Full,
    Backed,
}

impl Mode {
    pub(super) fn label(self) -> &'static str {
        match self {
            Self::Rowless => "rowless",
            Self::Full => "full",
            Self::Backed => "backed",
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub(super) enum Warning {
    MissingGrant,
    WrongGrant,
    StaleEpoch,
    Revoked,
    Unavailable,
    ShortGrant,
    StaleTemplate,
    /// The miner waits: the transport is not running.
    NoTransport,
    /// The miner waits: no connected peer is usable.
    NoPeer,
    /// The miner waits: the saved sync job is not running.
    NotFollowing,
    /// The miner waits: no complete follow round has yet found the checked
    /// head current.
    CatchingUp,
    /// The miner waits: the service is at an operator resource cap.
    ResourceLimit,
}

impl Warning {
    const ALL: [Self; 12] = [
        Self::MissingGrant,
        Self::WrongGrant,
        Self::StaleEpoch,
        Self::Revoked,
        Self::Unavailable,
        Self::ShortGrant,
        Self::StaleTemplate,
        Self::NoTransport,
        Self::NoPeer,
        Self::NotFollowing,
        Self::CatchingUp,
        Self::ResourceLimit,
    ];

    fn parse(value: &str) -> io::Result<Self> {
        Self::ALL
            .into_iter()
            .find(|warning| warning.label() == value)
            .ok_or_else(|| io::ErrorKind::InvalidData.into())
    }

    pub(super) fn label(self) -> &'static str {
        match self {
            Self::MissingGrant => "missing-grant",
            Self::WrongGrant => "wrong-grant",
            Self::StaleEpoch => "stale-epoch",
            Self::Revoked => "revoked",
            Self::Unavailable => "unavailable",
            Self::ShortGrant => "short-grant",
            Self::StaleTemplate => "stale-template",
            Self::NoTransport => "no-transport",
            Self::NoPeer => "no-peer",
            Self::NotFollowing => "not-following",
            Self::CatchingUp => "catching-up",
            Self::ResourceLimit => "resource-limit",
        }
    }

    /// Whether the miner holds all work while this warning is published.
    pub(super) fn waits(self) -> bool {
        matches!(
            self,
            Self::NoTransport
                | Self::NoPeer
                | Self::NotFollowing
                | Self::CatchingUp
                | Self::ResourceLimit
        )
    }

    /// Every label the host publishes.
    pub(super) fn labels() -> impl Iterator<Item = &'static str> {
        Self::ALL.into_iter().map(Self::label)
    }
}

#[derive(Debug)]
pub(super) enum ReadFailure {
    Replaced,
    Io(io::Error),
}

impl From<io::Error> for ReadFailure {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

pub(super) fn read(data: &Root) -> Result<Option<Snapshot>, ReadFailure> {
    match data.mining_host(false) {
        Ok(dir) => read_snapshot(&dir),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
    }
}

fn read_snapshot(dir: &Root) -> Result<Option<Snapshot>, ReadFailure> {
    #[cfg(unix)]
    let sample = private::sample(dir, FILE, MAX_BYTES, is_live)?;
    #[cfg(windows)]
    let sample = private::sample_generation(dir, FILE, MAX_BYTES)?;
    match sample {
        private::Sample::Absent => Ok(None),
        private::Sample::Replaced => Err(ReadFailure::Replaced),
        private::Sample::Checked(bytes, live) => {
            let mut snapshot: Snapshot =
                serde_json::from_slice(&bytes).map_err(io::Error::other)?;
            if !live {
                snapshot.activity = Activity::Stopped;
            }
            Ok(Some(snapshot))
        }
    }
}

#[cfg(unix)]
fn is_live(file: &File) -> io::Result<bool> {
    match fs::flock(file, FlockOperation::NonBlockingLockShared) {
        Ok(()) => Ok(false),
        Err(rustix::io::Errno::WOULDBLOCK) => Ok(true),
        Err(error) => Err(error.into()),
    }
}

const HISTORY_FILE: &str = "templates-v1.json";
const HISTORY_BYTES: u64 = 128 * 1024;
pub(super) const HISTORY_LIMIT: usize = 32;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Recorded {
    pub(super) job: u64,
    pub(super) parent: (u32, u32, u64, Hash),
    pub(super) payout: Hash,
    pub(super) grant: Option<Hash>,
    pub(super) template: Hash,
    pub(super) mode: Mode,
    pub(super) block_pay: u128,
    pub(super) gross: u128,
    pub(super) cut: u128,
    pub(super) authors: u128,
    pub(super) tips: u128,
    pub(super) producer_award: u128,
    pub(super) award_unlock: u64,
    pub(super) exposure: u128,
    pub(super) required: u128,
    pub(super) bond: u128,
    pub(super) free: (Option<u128>, Option<u128>),
    pub(super) bond_return: Option<u64>,
    pub(super) warning: Option<Warning>,
    pub(super) mined: Option<Hash>,
}

pub(super) fn history(data: &Root) -> Result<Vec<Recorded>, ReadFailure> {
    match data.mining_host(false) {
        Ok(dir) => match read_history(&dir) {
            Err(ReadFailure::Replaced) => read_history(&dir),
            result => result,
        },
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(error) => Err(error.into()),
    }
}

fn read_history(dir: &Root) -> Result<Vec<Recorded>, ReadFailure> {
    #[cfg(unix)]
    let sample = private::sample(dir, HISTORY_FILE, HISTORY_BYTES, |_| Ok(()))?;
    #[cfg(windows)]
    let sample = private::sample_generation(dir, HISTORY_FILE, HISTORY_BYTES)?;
    match sample {
        private::Sample::Checked(bytes, _) => {
            let history: Vec<Recorded> =
                serde_json::from_slice(&bytes).map_err(io::Error::other)?;
            if history.len() > HISTORY_LIMIT {
                return Err(io::Error::from(io::ErrorKind::InvalidData).into());
            }
            Ok(history)
        }
        private::Sample::Absent => Ok(Vec::new()),
        private::Sample::Replaced => Err(ReadFailure::Replaced),
    }
}

/// The runner owns both the transient publication and the durable history.
pub(super) mod publish {
    use nacre_order::node::{At, MiningMode};

    use crate::mining::lifecycle::TemplateRecord;

    use super::*;
    #[cfg(windows)]
    use nacre_host::windows::lease::Lease as File;

    pub(crate) struct Publisher {
        dir: Root,
        publication: Option<File>,
        _owner: File,
        snapshot: Option<Snapshot>,
        history: Vec<Recorded>,
        current_job: Option<u64>,
        warning: Option<Warning>,
    }

    impl Publisher {
        pub(crate) fn open(data: &Root) -> io::Result<Self> {
            private::check_private_dir(data)?;
            let dir = data.mining_host(true)?;
            #[cfg(unix)]
            let owner = fs::openat(
                dir.launcher_dir(),
                ".",
                fs::OFlags::RDONLY | fs::OFlags::DIRECTORY | fs::OFlags::CLOEXEC,
                fs::Mode::empty(),
            )?;
            #[cfg(unix)]
            fs::flock(&owner, FlockOperation::NonBlockingLockExclusive)?;
            #[cfg(unix)]
            let owner = File::from(owner);
            #[cfg(windows)]
            let owner =
                super::super::journal::storage::writer(&dir.private_directory()?, "miner-owner")?;
            let reopen = |error| match error {
                ReadFailure::Replaced => io::ErrorKind::Interrupted.into(),
                ReadFailure::Io(error) => error,
            };
            let snapshot = read_snapshot(&dir).map_err(reopen)?;
            let history = read_history(&dir).map_err(reopen)?;
            Ok(Self {
                dir,
                publication: None,
                _owner: owner,
                snapshot,
                history,
                current_job: None,
                warning: None,
            })
        }

        pub(crate) fn configuration(&self) -> Option<(Hash, Option<Hash>)> {
            self.snapshot.map(|s| (s.payout, s.configured))
        }

        pub(crate) fn configure(
            &mut self,
            payout: Hash,
            configured: Option<Hash>,
        ) -> io::Result<()> {
            self.write(Snapshot {
                payout,
                configured,
                activity: Activity::Stopped,
            })?;
            #[cfg(unix)]
            fs::fsync(self.dir.launcher_dir())?;
            #[cfg(windows)]
            super::super::journal::storage::sync_dir(&self.dir.private_directory()?)?;
            Ok(())
        }

        pub(crate) fn activity(&mut self, activity: Activity) -> io::Result<()> {
            let mut snapshot = self.snapshot.ok_or(io::ErrorKind::InvalidInput)?;
            snapshot.activity = activity;
            self.write(snapshot)
        }

        pub(crate) fn warn(&mut self, warning: Option<Warning>) {
            self.warning = warning;
        }

        pub(crate) fn idle(&mut self) -> io::Result<()> {
            self.activity(self.warning.map_or(Activity::Idle, Activity::IdleWarning))
        }

        pub(crate) fn candidate(&mut self, record: &TemplateRecord) -> io::Result<()> {
            let snapshot = self.snapshot.ok_or(io::ErrorKind::InvalidInput)?;
            if snapshot.payout != record.payout {
                return Err(io::ErrorKind::InvalidInput.into());
            }
            let mode = match record.mode {
                MiningMode::Rowless => Mode::Rowless,
                MiningMode::Full => Mode::Full,
                MiningMode::Backed => Mode::Backed,
                MiningMode::Idle => return Err(io::ErrorKind::InvalidData.into()),
            };
            let warning = record.warning.map(Warning::parse).transpose()?;
            if record.required > 0 {
                self.warn(warning);
            }
            let at = record.parent.head;
            let prior = self.history.last();
            let repeated = prior.filter(|prior| {
                prior.template == record.template
                    && prior.payout == record.payout
                    && prior.grant == snapshot.configured
                    && prior.mined.is_none()
                    && prior.warning.map(Warning::label) == record.warning
            });
            let job = if let Some(prior) = repeated {
                prior.job
            } else {
                let job = prior
                    .map_or(0, |row| row.job)
                    .checked_add(1)
                    .ok_or(io::ErrorKind::InvalidData)?;
                if self.history.len() == HISTORY_LIMIT {
                    self.history.remove(0);
                }
                self.history.push(Recorded {
                    job,
                    parent: (at.network, at.fork, at.height, at.block_id),
                    payout: record.payout,
                    grant: snapshot.configured,
                    template: record.template,
                    mode,
                    block_pay: record.block_pay,
                    gross: record.gross,
                    cut: record.cut,
                    authors: record.authors,
                    tips: record.tips,
                    producer_award: record.producer_award,
                    award_unlock: record.award_unlock,
                    exposure: record.exposure,
                    required: record.required,
                    bond: record.bond,
                    free: record.free,
                    bond_return: record.bond_return,
                    warning,
                    mined: None,
                });
                self.save_history()?;
                job
            };
            self.current_job = Some(job);
            self.activity(Activity::Candidate(Candidate {
                parent: at.block_id,
                revision: Some(record.parent.revision),
                template: record.template,
                mode,
                required: record.required,
                bond: record.bond,
                usable_bond: record.bond,
                return_height: record.bond_return,
                warning: warning.or(self.warning),
            }))
        }

        pub(crate) fn finish(&mut self, mined: Option<At>) -> io::Result<()> {
            let job = self.current_job.take();
            if let Some(mined) = mined
                && let Some(row) = self.history.last_mut().filter(|row| Some(row.job) == job)
            {
                row.mined = Some(mined.block_id);
                self.save_history()?;
            }
            self.idle()
        }

        fn save_history(&self) -> io::Result<()> {
            let bytes = serde_json::to_vec(&self.history).map_err(io::Error::other)?;
            private::replace_durable(&self.dir, HISTORY_FILE, &bytes)
        }

        pub(super) fn write(&mut self, snapshot: Snapshot) -> io::Result<()> {
            let bytes = serde_json::to_vec(&snapshot).map_err(io::Error::other)?;
            if bytes.len() as u64 > MAX_BYTES {
                return Err(io::ErrorKind::FileTooLarge.into());
            }
            self.publication = Some(private::replace_locked(&self.dir, FILE, &bytes)?);
            self.snapshot = Some(snapshot);
            Ok(())
        }
    }

    #[cfg(unix)]
    impl Drop for Publisher {
        fn drop(&mut self) {
            // A child forked while the publisher was open shares its open
            // file descriptions until its exec. Unlock before closing, so
            // readers see the miner stopped and the next publisher opens
            // (spec 12 §2).
            let unlock = |file: &File| {
                while fs::flock(file, FlockOperation::Unlock) == Err(rustix::io::Errno::INTR) {}
            };
            if let Some(publication) = &self.publication {
                unlock(publication);
            }
            unlock(&self._owner);
        }
    }
}

#[cfg(all(test, windows))]
#[test]
fn win_host_state_reopens_configuration_without_stale_activity() {
    use crate::local::journal::storage::TestTree;

    let tree = TestTree::new();
    let data = tree.root();
    assert!(read(&data).unwrap().is_none());
    let mut publisher = publish::Publisher::open(&data).unwrap();
    assert!(
        matches!(publish::Publisher::open(&data), Err(error) if error.kind() == io::ErrorKind::WouldBlock)
    );
    publisher.configure([1; 32], Some([2; 32])).unwrap();
    publisher
        .write(Snapshot {
            payout: [1; 32],
            configured: Some([2; 32]),
            activity: Activity::Idle,
        })
        .unwrap();
    assert!(matches!(
        read(&data).unwrap().unwrap().activity,
        Activity::Idle
    ));
    drop(publisher);
    let status = read(&data).unwrap().unwrap();
    assert!(matches!(status.activity, Activity::Stopped));
    assert_eq!(status.configured, Some([2; 32]));
    let publisher = publish::Publisher::open(&data).unwrap();
    assert_eq!(publisher.configuration(), Some(([1; 32], Some([2; 32]))));
}

#[cfg(test)]
#[test]
fn win_host_state_checks_status_size_and_generation_liveness() {
    #[cfg(windows)]
    use super::journal::storage::TestTree;
    #[cfg(unix)]
    use super::roots::tests::TestTree;

    let tree = TestTree::new();
    let data = Root::approve_data(tree.0.to_str().unwrap()).unwrap();
    let dir = data.mining_host(true).unwrap();
    let snapshot = Snapshot {
        payout: [3; 32],
        configured: None,
        activity: Activity::Idle,
    };
    let mut bytes = serde_json::to_vec(&snapshot).unwrap();
    for length in [MAX_BYTES - 1, MAX_BYTES, MAX_BYTES + 1] {
        bytes.resize(length as usize, b' ');
        let lease = private::replace_locked(&dir, FILE, &bytes).unwrap();
        if length <= MAX_BYTES {
            assert!(matches!(
                read(&data).unwrap().unwrap().activity,
                Activity::Idle
            ));
            // A child another test forked keeps the open file description,
            // and with it the lock, until its exec.
            #[cfg(unix)]
            lease.unlock().unwrap();
            drop(lease);
            assert!(matches!(
                read(&data).unwrap().unwrap().activity,
                Activity::Stopped
            ));
        } else {
            assert!(
                matches!(read(&data), Err(ReadFailure::Io(error)) if error.kind() == io::ErrorKind::FileTooLarge)
            );
        }
    }
}

/// A child forked while a miner publishes shares the publisher's open file
/// descriptions until its exec. Dropping the publisher still shows the miner
/// stopped and lets the next publisher open (spec 12 §2).
#[cfg(all(test, unix))]
#[test]
fn dropped_publisher_unlocks_before_a_forked_child_execs() {
    use super::roots::{tests::TestTree, with_child_before_exec};

    let tree = TestTree::new();
    let data = Root::approve_data(tree.0.to_str().unwrap()).unwrap();
    let mut publisher = publish::Publisher::open(&data).unwrap();
    publisher
        .write(Snapshot {
            payout: [1; 32],
            configured: None,
            activity: Activity::Idle,
        })
        .unwrap();
    with_child_before_exec(|| {
        assert!(matches!(
            read(&data).unwrap().unwrap().activity,
            Activity::Idle
        ));
        drop(publisher);
        assert!(matches!(
            read(&data).unwrap().unwrap().activity,
            Activity::Stopped
        ));
        let next = publish::Publisher::open(&data).unwrap();
        assert!(matches!(
            publish::Publisher::open(&data),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock
        ));
        drop(next);
    });
}

#[cfg(all(test, windows))]
#[test]
#[ignore = "subprocess entry point"]
fn win_host_state_child() {
    let path = std::env::var("NACRE_STATE_MINER_ROOT").unwrap();
    let data = Root::approve_data(&path).unwrap();
    let mut publisher = publish::Publisher::open(&data).unwrap();
    publisher.configure([1; 32], Some([2; 32])).unwrap();
    publisher
        .write(Snapshot {
            payout: [1; 32],
            configured: Some([2; 32]),
            activity: Activity::Idle,
        })
        .unwrap();
    super::journal::storage::pause_for_kill("mining snapshot published");
}

#[cfg(all(test, windows))]
#[test]
fn win_host_state_does_not_report_a_killed_miner_live() {
    use super::journal::storage::{TestTree, kill_at_marker};

    let tree = TestTree::new();
    let data = tree.root();
    kill_at_marker(
        std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "local::host_state::win_host_state_child",
                "--ignored",
                "--nocapture",
            ])
            .env("NACRE_STATE_MINER_ROOT", &tree.0),
        "mining snapshot published",
    );
    let snapshot = read(&data).unwrap().unwrap();
    assert_eq!(snapshot.payout, [1; 32]);
    assert_eq!(snapshot.configured, Some([2; 32]));
    assert!(matches!(snapshot.activity, Activity::Stopped));
}
