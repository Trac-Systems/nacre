//! Local status measurements and redacted transport logs.

use std::{collections::VecDeque, time::SystemTime};

use nacre_codec::Hash;
use nacre_order::node::{At, ReadPin, ScoreCheckCoverage};
use nacre_rules::{
    WorkKeyObservation, WorkProofSample, WorkVmSample, WorkVmState, work_key_height,
    work_key_observation, work_proof_sample, work_vm_sample,
};

use super::{codec::Value, daemon::object, manifest::schema::Code};

const LOG_CAPACITY: usize = 1024;
pub(super) type LogPosition = Option<(u64, u64)>;

#[derive(Clone, Copy)]
pub(super) enum TransportStartup {
    Mode {
        home_router: bool,
    },
    #[cfg(unix)]
    MissingBundle,
    #[cfg(unix)]
    StartupFailed,
}

impl TransportStartup {
    pub(super) fn text(self) -> &'static str {
        match self {
            Self::Mode { home_router: true } => "Home router mode: on",
            Self::Mode { home_router: false } => "Home router mode: off",
            #[cfg(unix)]
            Self::MissingBundle => "Transport unavailable (sidecar bundle missing).",
            #[cfg(unix)]
            Self::StartupFailed => "Transport unavailable (sidecar startup failed).",
        }
    }
}

/// Only fixed messages, operator settings and redacted measurements cross
/// the log boundary. Sidecar text and peer identifiers stay private.
#[derive(Clone, Copy)]
pub(super) enum TransportEvent {
    Startup(TransportStartup),
    /// A peer connection, direct or through a blind relay.
    Connected {
        relayed: bool,
    },
    Disconnected {
        relayed: bool,
    },
    Reconnected {
        relayed: bool,
    },
    Restarted,
    /// The service caps in force, recorded once at startup.
    Caps(super::limits::Applied),
    /// The configured read allowlist for agents, recorded once at startup.
    AgentReads(super::agent_reads::AgentReads),
    FollowArchiveChanged,
    FollowDomainRefused,
    Mining(MiningEvent),
    LocalCheckShortfall {
        principal: Hash,
        at: At,
        payload_bytes: u64,
        resource: &'static str,
        required: u128,
        available: u128,
    },
}

/// The host miner's supervision events.
#[derive(Clone, Copy)]
pub(super) enum MiningEvent {
    /// Work waits for this readiness condition.
    Waiting(super::host_state::Warning),
    /// The node is ready again and work resumes.
    Resumed,
    /// The mining thread ended with an error. The node stops.
    Failed,
    /// The service stayed above its memory ceiling. The node stops.
    Overrun,
    /// The service stayed above its CPU bound. The node stops.
    CpuOverrun,
}

impl TransportEvent {
    fn message(self) -> (&'static str, std::borrow::Cow<'static, str>) {
        let (level, text) = match self {
            Self::Caps(applied) => return ("info", applied.text().into()),
            Self::AgentReads(reads) => return ("info", reads.text().into()),
            Self::LocalCheckShortfall {
                at,
                payload_bytes,
                resource,
                required,
                available,
                ..
            } => {
                return (
                    "warn",
                    format!(
                        "Local check for {payload_bytes} payload bytes at network {} fork {} height {} block {} requires {required} bytes of {resource} with {available} bytes available.",
                        at.network,
                        at.fork,
                        at.height,
                        blake3::Hash::from_bytes(at.block_id).to_hex(),
                    )
                    .into(),
                );
            }
            Self::Mining(event) => event.message(),
            Self::FollowArchiveChanged => (
                "warn",
                "Following stopped because the archive directory identity changed while retry work was queued.",
            ),
            Self::FollowDomainRefused => (
                "warn",
                "Following refused a discovery query because the peer and archive transport domains did not match.",
            ),
            Self::Startup(TransportStartup::Mode { home_router: true }) => (
                "info",
                "Home router mode: on (32 peers, 3 parallel connection attempts, random-port hole punching disabled).",
            ),
            Self::Startup(startup @ TransportStartup::Mode { .. }) => ("info", startup.text()),
            #[cfg(unix)]
            Self::Startup(startup) => ("warn", startup.text()),
            Self::Connected { relayed: false } => ("info", "Direct peer connected."),
            Self::Connected { relayed: true } => ("info", "Relayed peer connected."),
            Self::Disconnected { relayed: false } => ("warn", "Direct peer disconnected."),
            Self::Disconnected { relayed: true } => ("warn", "Relayed peer disconnected."),
            Self::Reconnected { relayed: false } => ("info", "Direct peer reconnected."),
            Self::Reconnected { relayed: true } => ("info", "Relayed peer reconnected."),
            Self::Restarted => ("warn", "Transport restarted. Peers must reconnect."),
        };
        (level, text.into())
    }
}

impl MiningEvent {
    fn message(self) -> (&'static str, &'static str) {
        use super::host_state::Warning;
        match self {
            Self::Waiting(Warning::NoTransport) => {
                ("warn", "Mining waits: the transport is not running.")
            }
            Self::Waiting(Warning::NoPeer) => ("warn", "Mining waits: no usable peer."),
            Self::Waiting(Warning::NotFollowing) => {
                ("warn", "Mining waits: the sync job is not running.")
            }
            Self::Waiting(Warning::CatchingUp) => (
                "info",
                "Mining waits: the peers have not yet confirmed the checked head.",
            ),
            Self::Waiting(Warning::ResourceLimit) => {
                ("warn", "Mining waits: the service is at its resource cap.")
            }
            Self::Waiting(_) => ("warn", "Mining waits."),
            Self::Resumed => ("info", "Mining resumed on a current checked parent."),
            Self::Failed => (
                "error",
                "Mining stopped after a failure. The node stops once its duties allow.",
            ),
            Self::Overrun => (
                "error",
                "The service stayed above its memory ceiling. The node stops once its duties allow.",
            ),
            Self::CpuOverrun => (
                "error",
                "The service stayed above its CPU cap. The node stops once its duties allow.",
            ),
        }
    }
}

struct LogEntry {
    time_ms: u64,
    event: TransportEvent,
}

#[derive(Default)]
pub(super) struct TransportLog {
    entries: VecDeque<LogEntry>,
    next: u64,
}

impl TransportLog {
    pub(super) fn record(&mut self, event: TransportEvent) {
        if self.entries.len() == LOG_CAPACITY {
            self.entries.pop_front();
        }
        let time_ms = SystemTime::UNIX_EPOCH.elapsed().map_or(0, |elapsed| {
            u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
        });
        self.entries.push_back(LogEntry { time_ms, event });
        self.next += 1;
    }

    pub(super) fn page(
        &self,
        principal: Option<Hash>,
        limit: u32,
        after: LogPosition,
    ) -> Result<(Vec<Value>, LogPosition), Code> {
        let first = self.next - self.entries.len() as u64;
        // The cursor freezes the upper bound. New events do not change a
        // page already in progress, and a lost unread entry expires it.
        let (offset, end) = after.unwrap_or((first, self.next));
        if offset < first || offset > end || end > self.next {
            return Err(Code::StaleCursor);
        }
        let mut visible = self
            .entries
            .range((offset - first) as usize..(end - first) as usize)
            .enumerate()
            .filter(|(_, entry)| match entry.event {
                TransportEvent::LocalCheckShortfall {
                    principal: owner, ..
                } => principal == Some(owner),
                _ => true,
            });
        let items = visible
            .by_ref()
            .take(limit as usize)
            .map(|(_, entry)| {
                let (level, text) = entry.event.message();
                object([
                    ("time_ms", Value::String(entry.time_ms.to_string())),
                    ("level", Value::String(level.into())),
                    ("text", Value::String(text.into_owned())),
                ])
            })
            .collect();
        let next = visible
            .next()
            .map(|(index, _)| (offset + index as u64, end));
        Ok((items, next))
    }
}

pub(super) fn logs(call: super::registry::Start<'_>) -> Result<Value, Code> {
    let (node, intent, input) = call.into_parts::<super::daemon::Node>()?;
    let intent = intent.read()?;
    let principal = Some(super::jobs::principal_key(&intent.principal));
    let codec = super::codec::OperationCodec::new("node/logs")?;
    node.1
        .page_keyed(
            &intent.principal,
            &codec,
            &input,
            (intent.branch, intent.at),
            |limit, after| node.16.logs(principal, limit, after),
        )
        .map(super::page::Page::into_value)
}

#[allow(
    dead_code,
    reason = "The budget report consumes the full measurements."
)]
pub(super) struct Sample<T> {
    pub value: T,
    pub sampled_at: SystemTime,
}

pub(super) struct NextWorkKey {
    pub height: Option<u64>,
    pub hash: Option<Hash>,
}

/// A checked anchor used to simulate an epoch boundary in the isolated
/// measurements test process. Proof verification uses its regular key schedule.
#[cfg(all(test, unix))]
pub(super) static FIXTURE_NEXT_WORK_KEY: std::sync::OnceLock<At> = std::sync::OnceLock::new();

impl NextWorkKey {
    pub(super) fn for_pin<D>(pin: &ReadPin<'_, D>) -> Self {
        #[cfg(all(test, unix))]
        if let Some(at) = FIXTURE_NEXT_WORK_KEY.get()
            && pin
                .ancestor(at.height)
                .is_ok_and(|ancestor| ancestor == *at)
        {
            return Self {
                height: Some(at.height),
                hash: Some(at.block_id),
            };
        }
        Self::resolve(pin.at().height, |height| {
            pin.ancestor(height).ok().map(|at| at.block_id)
        })
    }

    pub(super) fn observation(&self) -> Option<KeyedWork> {
        self.hash.and_then(KeyedWork::sample)
    }

    pub(super) fn proofs(&self) -> Option<WorkProofSample> {
        self.hash.as_ref().and_then(work_proof_sample)
    }

    fn resolve(parent_height: u64, ancestor: impl FnOnce(u64) -> Option<Hash>) -> Self {
        let height = parent_height
            .checked_add(1)
            .and_then(|height| work_key_height(height).ok());
        Self {
            height,
            hash: height.and_then(ancestor),
        }
    }
}

pub(super) struct WorkObservation {
    pub key: NextWorkKey,
    vm: Option<WorkVmSample>,
}

impl WorkObservation {
    fn for_pin<D>(pin: &ReadPin<'_, D>) -> Self {
        Self::sample(NextWorkKey::for_pin(pin), work_vm_sample)
    }

    fn sample(key: NextWorkKey, vm_sample: impl FnOnce(&Hash) -> Option<WorkVmSample>) -> Self {
        let vm = key.hash.as_ref().and_then(vm_sample);
        Self { key, vm }
    }

    #[cfg(test)]
    pub(super) fn sample_at(
        parent_height: u64,
        ancestor: impl FnOnce(u64) -> Option<Hash>,
        vm_sample: impl FnOnce(&Hash) -> Option<WorkVmSample>,
    ) -> Self {
        Self::sample(NextWorkKey::resolve(parent_height, ancestor), vm_sample)
    }

    pub(super) fn prepared(&self) -> bool {
        self.vm
            .is_some_and(|sample| sample.state == WorkVmState::Ready)
    }

    pub(super) fn warning(&self) -> Option<&'static str> {
        match self.vm.map(|sample| sample.state) {
            Some(WorkVmState::Ready) => None,
            Some(WorkVmState::Preparing) => Some(super::diagnostic::VM_PREPARING),
            Some(WorkVmState::Failed) => Some(super::diagnostic::VM_FAILED),
            None => Some(super::diagnostic::VM_UNAVAILABLE),
        }
    }
}

/// A budget sample for one key. The cache is shared across its VM admissions.
pub(super) struct KeyedWork {
    pub key: Hash,
    pub cache_bytes: u64,
    pub vm_bytes: u128,
    pub vm: Option<WorkVmSample>,
}

impl KeyedWork {
    pub(super) fn sample(key: Hash) -> Option<Self> {
        work_key_observation(&key).map(|observation| Self::new(key, observation))
    }

    pub(super) fn new(key: Hash, observation: WorkKeyObservation) -> Self {
        let mut vm_bytes = 0;
        let vm = observation
            .vms
            .into_iter()
            .map(|vm| {
                vm_bytes += u128::from(vm.charged_bytes);
                vm.sample
            })
            .max_by_key(|sample| (sample.state == WorkVmState::Ready, sample.sampled_at));
        Self {
            key,
            cache_bytes: observation.cache_bytes,
            vm_bytes,
            vm,
        }
    }
}

pub(super) struct CheckerProgress {
    pub head: At,
    pub checked: At,
    pub coverage: Option<ScoreCheckCoverage>,
}

impl CheckerProgress {
    pub(super) fn lag(&self) -> u64 {
        // The coordinator guarantees checked is on the pinned head's ancestry.
        self.head.height - self.checked.height
    }
}

pub(super) struct Telemetry {
    pub work: WorkObservation,
    pub checker: Sample<CheckerProgress>,
}

impl Telemetry {
    pub(super) fn sample<D>(pin: &ReadPin<'_, D>, coverage: Option<ScoreCheckCoverage>) -> Self {
        let checker = CheckerProgress {
            head: pin.snapshot().head,
            checked: pin.at(),
            coverage,
        };
        Self {
            work: WorkObservation::for_pin(pin),
            checker: Sample {
                value: checker,
                sampled_at: SystemTime::now(),
            },
        }
    }

    pub(super) fn warning(&self) -> String {
        let coverage = match self.checker.value.coverage {
            Some(ScoreCheckCoverage::Missing { .. }) | None => Some(super::diagnostic::COVERAGE),
            _ => None,
        };
        [self.work.warning(), coverage]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>()
            .join(" ")
    }
}

pub(super) fn sample_peak_resident_bytes() -> Sample<Option<u64>> {
    Sample {
        value: peak_resident_bytes(),
        sampled_at: SystemTime::now(),
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn peak_resident_bytes() -> Option<u64> {
    use nix::sys::resource::{UsageWho, getrusage};

    let usage = getrusage(UsageWho::RUSAGE_SELF).ok()?;
    let bytes_per_unit = if cfg!(target_os = "linux") { 1024 } else { 1 };
    rss_bytes(usage.max_rss(), bytes_per_unit)
}

#[cfg(any(test, target_os = "linux", target_os = "macos"))]
fn rss_bytes(value: std::ffi::c_long, bytes_per_unit: u64) -> Option<u64> {
    u64::try_from(value).ok()?.checked_mul(bytes_per_unit)
}

#[cfg(windows)]
fn peak_resident_bytes() -> Option<u64> {
    windows_peak_resident_bytes(nacre_host::windows::capacity::current_process_usage).ok()
}

#[cfg(windows)]
fn windows_peak_resident_bytes(
    sample: impl FnOnce() -> std::io::Result<nacre_host::windows::capacity::ProcessUsage>,
) -> std::io::Result<u64> {
    Ok(sample()?.peak_working_set_bytes)
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn peak_resident_bytes() -> Option<u64> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transport_view_retains_bounded_snapshots() {
        let mut log = TransportLog::default();
        assert_eq!(log.page(None, 20, None), Ok((vec![], None)));
        log.record(TransportEvent::Connected { relayed: false });
        log.record(TransportEvent::Disconnected { relayed: false });
        let (_, cursor) = log.page(None, 1, None).unwrap();
        assert_eq!(cursor, Some((1, 2)));
        log.record(TransportEvent::Reconnected { relayed: false });
        let (items, next) = log.page(None, 100, cursor).unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(
            items[0].get("text").and_then(Value::as_str),
            Some("Direct peer disconnected.")
        );
        assert!(next.is_none());

        for _ in 0..LOG_CAPACITY {
            log.record(TransportEvent::Connected { relayed: false });
        }
        assert_eq!(log.page(None, 100, cursor), Err(Code::StaleCursor));
        let mut cursor = None;
        let mut read = 0;
        loop {
            let (items, next) = log.page(None, 100, cursor).unwrap();
            assert!(items.len() <= 100);
            read += items.len();
            cursor = next;
            if cursor.is_none() {
                break;
            }
        }
        assert_eq!(read, LOG_CAPACITY);
    }

    #[test]
    fn rotation_and_branch_replacement_require_readiness_for_each_key() {
        let genesis = [1; 32];
        let prepared = [2; 32];
        let replacement = [3; 32];
        let sample = |state| WorkVmSample {
            state,
            sampled_at: SystemTime::UNIX_EPOCH,
            preparation: None,
            timing: None,
        };
        let observe =
            |height, at_preparation, rotated_state, replacement_state: Option<WorkVmState>| {
                WorkObservation::sample_at(
                    height,
                    |key_height| match key_height {
                        0 => Some(genesis),
                        1984 => Some(at_preparation),
                        _ => None,
                    },
                    |key| {
                        if *key == genesis {
                            Some(sample(WorkVmState::Ready))
                        } else if *key == prepared {
                            Some(sample(rotated_state))
                        } else {
                            replacement_state.map(sample)
                        }
                    },
                )
            };
        let before = observe(2047, prepared, WorkVmState::Preparing, None);
        assert_eq!(before.key.hash, Some(genesis));
        assert!(before.prepared());
        let rotated = observe(2048, prepared, WorkVmState::Preparing, None);
        assert_eq!(rotated.key.height, Some(1984));
        assert_eq!(rotated.key.hash, Some(prepared));
        assert!(!rotated.prepared());
        assert_eq!(
            rotated.warning(),
            Some("RandomX VM preparation is in progress.")
        );

        assert!(observe(2048, prepared, WorkVmState::Ready, None).prepared());
        let replaced = observe(2048, replacement, WorkVmState::Ready, None);
        assert_eq!(replaced.key.height, rotated.key.height);
        assert_eq!(replaced.key.hash, Some(replacement));
        assert!(!replaced.prepared());
        let failed = observe(
            2048,
            replacement,
            WorkVmState::Ready,
            Some(WorkVmState::Failed),
        );
        assert!(!failed.prepared());
        assert_eq!(failed.warning(), Some("RandomX VM preparation failed."));
        assert!(
            observe(
                2048,
                replacement,
                WorkVmState::Ready,
                Some(WorkVmState::Ready)
            )
            .prepared()
        );
    }

    #[test]
    fn missing_key_ancestry_and_height_overflow_leave_work_unknown() {
        let missing = WorkObservation::sample_at(
            2048,
            |height| {
                assert_eq!(height, 1984);
                None
            },
            |_| panic!("a sample requires the checked key"),
        );
        assert_eq!(missing.key.height, Some(1984));
        assert_eq!(missing.key.hash, None);
        assert_eq!(
            missing.warning(),
            Some(super::super::diagnostic::VM_UNAVAILABLE)
        );

        let overflow = WorkObservation::sample_at(
            u64::MAX,
            |_| panic!("the next height must be representable"),
            |_| panic!("a sample requires the checked key"),
        );
        assert_eq!(overflow.key.height, None);
        assert_eq!(overflow.key.hash, None);
        assert!(!overflow.prepared());
    }

    #[test]
    fn missing_coverage_and_zero_measurements_remain_distinct() {
        let at = At {
            network: 1,
            fork: 0,
            height: 24,
            block_id: [4; 32],
        };
        let mut telemetry = Telemetry {
            work: WorkObservation {
                key: NextWorkKey {
                    height: None,
                    hash: None,
                },
                vm: None,
            },
            checker: Sample {
                value: CheckerProgress {
                    head: at,
                    checked: at,
                    coverage: Some(ScoreCheckCoverage::Missing { rows: 24 }),
                },
                sampled_at: SystemTime::UNIX_EPOCH,
            },
        };
        assert_eq!(telemetry.checker.value.lag(), 0);
        telemetry.checker.value.checked.height -= 3;
        assert_eq!(telemetry.checker.value.lag(), 3);
        assert_eq!(rss_bytes(0, 1024), Some(0));
        assert_eq!(rss_bytes(-1, 1024), None);
        assert_eq!(rss_bytes(64, 1024), Some(65_536));
        assert_eq!(rss_bytes(64, 1), Some(64));
        assert!(
            telemetry
                .warning()
                .contains("Local score-check coverage is unavailable.")
        );
        telemetry.checker.value.coverage = Some(ScoreCheckCoverage::NoRows);
        assert!(
            !telemetry
                .warning()
                .contains("Local score-check coverage is unavailable.")
        );
    }

    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    #[test]
    fn measures_this_process_peak_resident_memory() {
        assert!(peak_resident_bytes().is_some_and(|bytes| bytes > 0));
        #[cfg(windows)]
        {
            use nacre_host::windows::capacity::current_process_usage;
            let sample = current_process_usage().unwrap();
            assert!(sample.peak_working_set_bytes >= sample.working_set_bytes);
            assert!(peak_resident_bytes().unwrap() >= sample.peak_working_set_bytes);
        }
    }

    #[cfg(windows)]
    #[test]
    fn win_peak_resident_measurement_preserves_native_failure() {
        let error =
            windows_peak_resident_bytes(|| Err(std::io::Error::from_raw_os_error(5))).unwrap_err();
        assert_eq!(error.raw_os_error(), Some(5));
    }
}
