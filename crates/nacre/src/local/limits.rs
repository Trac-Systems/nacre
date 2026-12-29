//! Operator caps for the whole local service, and the supervision that holds
//! the service within them.
//!
//! `limits.json` in the protected config root sets the caps beside the
//! mining configuration. Only the host writes it. The node installs them
//! before it opens its stores, so every worker pool and admission account of
//! the process sizes itself within them (`nacre_host::service`). The memory
//! ceiling counts this process and its live child processes together, so it
//! also holds on a host without control groups. Under a service manager with
//! its own CPU quota or memory maximum, the node reads those bounds as well
//! and the smaller one applies.
//!
//! A supervision task samples the process tree once a second. Near the
//! memory ceiling, or with the tree's CPU use above the thread cap, the host
//! miner holds new work. A tree that stays above its memory ceiling or its
//! CPU bound, with or without a miner to hold, or a mining thread that ends
//! with an error, makes the node stop through the guarded stop and exit with
//! a failure that the service manager sees. The thread cap sizes the worker
//! pools and is no scheduling ceiling: only a process-group quota of the
//! service manager holds the tree's CPU use at a hard bound.

use std::{
    collections::VecDeque,
    convert::Infallible,
    io,
    num::NonZeroUsize,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use nacre_host::service::{self, Caps, Usage};

use crate::failure::Failure;

use super::{
    admit::Admission,
    codec::{Value, decode_document},
    daemon::Node,
    manifest::schema::Code,
    private,
    roots::Root,
    telemetry::{MiningEvent, TransportEvent},
};

pub(super) const CONFIG: &str = "limits.json";
const SHAPE: &str = "{version:U,threads?:U,memory_mib?:U,gpu_headroom_mib?:U}";
const MAX_BYTES: u64 = 4096;
const MIB: u64 = 1 << 20;

/// Readings the CPU rate spans, about three seconds apart at one per second.
const CPU_WINDOW: usize = 4;
/// CPU use beside the capped worker pools: the follower, the transport and
/// the local listeners.
const CPU_SLACK_MILLICORES: u128 = 500;
/// How long the tree may stay at or above its memory ceiling, or above its
/// CPU bound: the thread cap plus [`CPU_SLACK_MILLICORES`].
pub(super) const OVERRUN_GRACE: Duration = Duration::from_secs(30);
const SAMPLE: Duration = Duration::from_secs(1);
/// Interval between guarded stop attempts after a failure while duties hold
/// the node.
const STOP_RETRY: Duration = Duration::from_secs(10);

/// The operator's caps as configured. `None` leaves a resource to the host.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(super) struct Limits {
    pub(super) threads: Option<NonZeroUsize>,
    pub(super) memory_mib: Option<u32>,
    pub(super) gpu_headroom_mib: Option<u32>,
}

impl Limits {
    pub(super) fn is_empty(self) -> bool {
        self == Self::default()
    }

    fn caps(self) -> Caps {
        Caps {
            threads: self.threads,
            memory_bytes: self.memory_mib.map(|mib| u64::from(mib) * MIB),
            gpu_headroom_bytes: self.gpu_headroom_mib.map(|mib| u64::from(mib) * MIB),
        }
    }
}

fn invalid() -> Failure {
    Failure::StatusRead {
        code: Code::InvalidArgument,
        message: "The service limits file is invalid.",
        hint: "Write version 1 with optional positive threads, memory_mib and \
               gpu_headroom_mib to limits.json in the launcher configuration directory."
            .into(),
    }
}

/// The configured caps. An absent file sets none. An unreadable or
/// malformed file refuses the start: a cap the operator wrote is never
/// silently dropped.
pub(super) fn read(config: &Root) -> Result<Limits, Failure> {
    let raw = match private::read_config(config, CONFIG, MAX_BYTES) {
        Ok(raw) => raw,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Limits::default()),
        Err(error) => return Err(Failure::startup_io(error, invalid())),
    };
    parse(&raw).ok_or_else(invalid)
}

fn parse(raw: &[u8]) -> Option<Limits> {
    let Ok(Value::Object(fields)) = decode_document(raw, SHAPE) else {
        return None;
    };
    if fields.get("version") != Some(&Value::Integer(1)) {
        return None;
    }
    let positive = |name| match fields.get(name) {
        None => Some(None),
        Some(value) => value.as_u32().filter(|count| *count > 0).map(Some),
    };
    Some(Limits {
        threads: positive("threads")?.and_then(|count| NonZeroUsize::new(count as usize)),
        memory_mib: positive("memory_mib")?,
        gpu_headroom_mib: positive("gpu_headroom_mib")?,
    })
}

/// The caps in force: the operator's within the host's own bounds.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Applied {
    pub(super) threads: NonZeroUsize,
    pub(super) memory_bytes: Option<u64>,
    pub(super) gpu_headroom_bytes: Option<u64>,
}

impl Applied {
    pub(super) fn text(self) -> String {
        let mib = |bytes: u64| bytes / MIB;
        format!(
            "Service caps: {} compute threads, {}, {}.",
            self.threads,
            self.memory_bytes.map_or_else(
                || "no memory ceiling".to_owned(),
                |bytes| format!("memory ceiling {} MiB", mib(bytes))
            ),
            self.gpu_headroom_bytes.map_or_else(
                || "no graphics headroom".to_owned(),
                |bytes| format!("graphics headroom {} MiB", mib(bytes))
            ),
        )
    }
}

/// Install `limits` for this process before any worker starts.
pub(super) fn apply(limits: Limits) -> Result<Applied, Failure> {
    let caps = limits.caps();
    service::install(caps).map_err(|error| {
        if error.kind() == io::ErrorKind::Unsupported {
            Failure::StatusRead {
                code: Code::Unsupported,
                message: "This host cannot measure the service memory for its ceiling.",
                hint: "Remove memory_mib from limits.json on this host.".into(),
            }
        } else {
            Failure::required_io(error, Code::Unavailable)
        }
    })?;
    let threads = nacre_host::available_parallelism()
        .map_err(|error| Failure::required_io(error, Code::Unavailable))?;
    Ok(Applied {
        threads,
        memory_bytes: caps.memory_bytes,
        gpu_headroom_bytes: caps.gpu_headroom_bytes,
    })
}

/// Holds the service within its caps from periodic readings of its
/// process tree.
pub(super) struct Monitor {
    threads: NonZeroUsize,
    memory: Option<u64>,
    readings: Mutex<Readings>,
    memory_high: AtomicBool,
    cpu_high: AtomicBool,
    overrun: AtomicBool,
    cpu_overrun: AtomicBool,
}

#[derive(Default)]
struct Readings {
    cpu: VecDeque<(Instant, u64)>,
    over_since: Option<Instant>,
    /// The first reading of the current run above the CPU bound.
    cpu_over_since: Option<Instant>,
}

impl Monitor {
    pub(super) fn new(applied: Applied) -> Self {
        Self {
            threads: applied.threads,
            memory: applied.memory_bytes,
            readings: Mutex::default(),
            memory_high: AtomicBool::new(false),
            cpu_high: AtomicBool::new(false),
            overrun: AtomicBool::new(false),
            cpu_overrun: AtomicBool::new(false),
        }
    }

    /// Fold one reading of the process tree in.
    ///
    /// Memory holds work from nine tenths of the ceiling until the tree is
    /// below three quarters again. A tree at or above the ceiling for
    /// [`OVERRUN_GRACE`] is an overrun, which stays latched.
    ///
    /// CPU holds work while the tree uses more than the thread cap plus a
    /// half core, and until other work has left the miner's share free. A
    /// tree that stays above that bound for [`OVERRUN_GRACE`], because the
    /// held miner was not the cause or there is none, is a CPU overrun,
    /// which stays latched.
    pub(super) fn observe(&self, at: Instant, usage: Usage) {
        let mut readings = self
            .readings
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(ceiling) = self.memory {
            let resident = u128::from(usage.resident_bytes);
            let ceiling_bytes = u128::from(ceiling);
            if resident * 10 >= ceiling_bytes * 9 {
                self.memory_high.store(true, Ordering::Release);
            } else if resident * 4 < ceiling_bytes * 3 {
                self.memory_high.store(false, Ordering::Release);
            }
            if resident >= ceiling_bytes {
                let since = *readings.over_since.get_or_insert(at);
                if at.saturating_duration_since(since) >= OVERRUN_GRACE {
                    self.overrun.store(true, Ordering::Release);
                }
            } else {
                readings.over_since = None;
            }
        }
        readings.cpu.push_back((at, usage.cpu_nanos));
        if readings.cpu.len() > CPU_WINDOW {
            readings.cpu.pop_front();
        }
        if let (Some(&(first, before)), Some(&(last, after))) =
            (readings.cpu.front(), readings.cpu.back())
        {
            let wall = last.saturating_duration_since(first).as_nanos();
            if let Some(millicores) =
                (u128::from(after.saturating_sub(before)) * 1000).checked_div(wall)
            {
                let bound = self.threads.get() as u128 * 1000 + CPU_SLACK_MILLICORES;
                if millicores > bound {
                    self.cpu_high.store(true, Ordering::Release);
                    let since = *readings.cpu_over_since.get_or_insert(at);
                    if at.saturating_duration_since(since) >= OVERRUN_GRACE {
                        self.cpu_overrun.store(true, Ordering::Release);
                    }
                } else {
                    readings.cpu_over_since = None;
                    if millicores <= CPU_SLACK_MILLICORES {
                        self.cpu_high.store(false, Ordering::Release);
                    }
                }
            }
        }
    }

    /// Whether the miner holds new work: the service is at a cap.
    pub(super) fn holds_work(&self) -> bool {
        self.memory_high.load(Ordering::Acquire) || self.cpu_high.load(Ordering::Acquire)
    }

    /// Whether running work must release its memory now.
    pub(super) fn sheds_memory(&self) -> bool {
        self.memory_high.load(Ordering::Acquire)
    }

    /// The tree stayed at or above its memory ceiling past the grace.
    pub(super) fn overrun(&self) -> bool {
        self.overrun.load(Ordering::Acquire)
    }

    /// The tree stayed above its CPU bound past the grace.
    pub(super) fn cpu_overrun(&self) -> bool {
        self.cpu_overrun.load(Ordering::Acquire)
    }
}

/// The failure that ended the service, for its exit status.
#[derive(Default)]
pub(super) struct Outcome(Mutex<Option<Code>>);

impl Outcome {
    pub(super) fn failure(&self) -> Option<Code> {
        *self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn fail(&self, code: Code) -> bool {
        let mut failure = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let first = failure.is_none();
        failure.get_or_insert(code);
        first
    }
}

/// Supervise the service until its process ends. `miner` is set once the
/// mining thread has ended. It never ends on its own: the serving loop ends
/// once a guarded stop is accepted.
pub(super) async fn supervise(
    admission: Arc<Admission<Node>>,
    monitor: Option<Arc<Monitor>>,
    miner: Option<Arc<AtomicBool>>,
    outcome: Arc<Outcome>,
) -> Infallible {
    if monitor.is_none() && miner.is_none() {
        return std::future::pending().await;
    }
    let mut tick = tokio::time::interval(SAMPLE);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut next_stop = None;
    loop {
        tick.tick().await;
        if let Some(monitor) = &monitor
            && let Ok(usage) = service::usage()
        {
            service::record_resident(usage.resident_bytes);
            monitor.observe(Instant::now(), usage);
        }
        step(
            &admission,
            monitor.as_deref(),
            miner.as_deref(),
            &outcome,
            &mut next_stop,
            Instant::now(),
        );
    }
}

/// One supervision step: note a new failure once, then try the guarded stop
/// until it is accepted. Returns whether a stop was accepted in this step.
pub(super) fn step(
    admission: &Admission<Node>,
    monitor: Option<&Monitor>,
    miner: Option<&AtomicBool>,
    outcome: &Outcome,
    next_stop: &mut Option<Instant>,
    now: Instant,
) -> bool {
    let Ok(open) = admission.update(|_, node| node.6.check_open().is_ok()) else {
        return false;
    };
    if !open {
        return false;
    }
    let cause = if miner.is_some_and(|ended| ended.load(Ordering::Acquire)) {
        Some((MiningEvent::Failed, Code::Internal))
    } else if monitor.is_some_and(Monitor::overrun) {
        Some((MiningEvent::Overrun, Code::LimitExceeded))
    } else if monitor.is_some_and(Monitor::cpu_overrun) {
        Some((MiningEvent::CpuOverrun, Code::LimitExceeded))
    } else {
        None
    };
    let Some((event, code)) = cause else {
        return false;
    };
    if outcome.fail(code) {
        let _ = admission.update(|_, node| node.16.record(TransportEvent::Mining(event)));
    }
    if next_stop.is_some_and(|at| now < at) {
        return false;
    }
    *next_stop = Some(now + STOP_RETRY);
    admission
        .update_publishing(|_, journal, node| {
            super::stop::guarded(node, journal, &mut None).is_ok()
        })
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limits_parse_positive_caps_only() {
        assert_eq!(parse(br#"{"version":1}"#), Some(Limits::default()));
        assert_eq!(
            parse(br#"{"version":1,"threads":2,"memory_mib":8192,"gpu_headroom_mib":4096}"#),
            Some(Limits {
                threads: NonZeroUsize::new(2),
                memory_mib: Some(8192),
                gpu_headroom_mib: Some(4096),
            })
        );
        for raw in [
            &br#"{"version":2}"#[..],
            br#"{"version":1,"threads":0}"#,
            br#"{"version":1,"memory_mib":0}"#,
            br#"{"version":1,"threads":"2"}"#,
            br#"{"version":1,"cpu":1}"#,
            br#"{"threads":1}"#,
            b"[]",
        ] {
            assert_eq!(parse(raw), None, "{}", String::from_utf8_lossy(raw));
        }
    }

    #[test]
    fn applied_caps_read_in_one_line() {
        let applied = Applied {
            threads: NonZeroUsize::MIN,
            memory_bytes: Some(8 << 30),
            gpu_headroom_bytes: None,
        };
        assert_eq!(
            applied.text(),
            "Service caps: 1 compute threads, memory ceiling 8192 MiB, no graphics headroom."
        );
    }

    fn monitor(threads: usize, memory: Option<u64>) -> Monitor {
        Monitor::new(Applied {
            threads: NonZeroUsize::new(threads).unwrap(),
            memory_bytes: memory,
            gpu_headroom_bytes: None,
        })
    }

    fn reading(resident_bytes: u64, cpu_nanos: u64) -> Usage {
        Usage {
            resident_bytes,
            cpu_nanos,
            processes: 1,
        }
    }

    #[test]
    fn memory_pressure_holds_work_then_overruns_after_the_grace() {
        let monitor = monitor(64, Some(1000));
        let start = Instant::now();
        monitor.observe(start, reading(800, 0));
        assert!(!monitor.holds_work());
        monitor.observe(start + SAMPLE, reading(900, 0));
        assert!(monitor.holds_work() && monitor.sheds_memory());
        // Hysteresis: still held between three quarters and nine tenths.
        monitor.observe(start + 2 * SAMPLE, reading(800, 0));
        assert!(monitor.holds_work());
        monitor.observe(start + 3 * SAMPLE, reading(700, 0));
        assert!(!monitor.holds_work() && !monitor.overrun());

        // At the ceiling: held at once, an overrun only after the grace.
        let over = start + 4 * SAMPLE;
        monitor.observe(over, reading(1000, 0));
        assert!(monitor.holds_work() && !monitor.overrun());
        monitor.observe(over + OVERRUN_GRACE - SAMPLE, reading(1200, 0));
        assert!(!monitor.overrun());
        // A dip below the ceiling restarts the grace.
        monitor.observe(over + OVERRUN_GRACE, reading(999, 0));
        monitor.observe(over + OVERRUN_GRACE + SAMPLE, reading(1000, 0));
        assert!(!monitor.overrun());
        monitor.observe(over + 2 * OVERRUN_GRACE + SAMPLE, reading(1000, 0));
        assert!(monitor.overrun());
        // The overrun stays latched.
        monitor.observe(over + 3 * OVERRUN_GRACE, reading(0, 0));
        assert!(monitor.overrun() && !monitor.holds_work());
    }

    #[test]
    fn cpu_above_the_thread_cap_holds_work_until_the_share_is_free() {
        let monitor = monitor(1, None);
        let start = Instant::now();
        let second = 1_000_000_000;
        let mut cpu = 0;
        let mut at = start;
        let mut feed = |cores_millis: u64| {
            at += SAMPLE;
            cpu += cores_millis * second / 1000;
            monitor.observe(at, reading(0, cpu));
            monitor.holds_work()
        };
        // One busy core and the node's own overhead fit the cap.
        assert!(!feed(1_200));
        assert!(!feed(1_200));
        assert!(!feed(1_200));
        // Other work beside the miner: about two cores over three seconds.
        assert!(!feed(2_000));
        assert!(feed(2_200));
        // The miner holds. The other work alone still uses a core.
        assert!(feed(1_000));
        assert!(feed(1_000));
        assert!(feed(1_000));
        // Once the other work ends, the miner's share is free again.
        assert!(feed(100));
        assert!(!feed(100));
        // Short runs above the bound are no overrun.
        assert!(!monitor.cpu_overrun());
        // No memory ceiling: memory never holds work.
        monitor.observe(at + SAMPLE, reading(u64::MAX, cpu));
        assert!(!monitor.sheds_memory() && !monitor.overrun());
    }

    #[test]
    fn cpu_above_its_bound_past_the_grace_is_an_overrun() {
        // One thread: the bound is one and a half cores. The node and its
        // transport child each use about one core, so holding mining work,
        // or a node without a miner, leaves the tree above it.
        let monitor = monitor(1, None);
        let second = 1_000_000_000;
        let mut cpu = 0;
        let mut at = Instant::now();
        let mut feed = |cores_millis: u64| {
            at += SAMPLE;
            cpu += cores_millis * second / 1000;
            monitor.observe(at, reading(0, cpu));
            (at, monitor.holds_work(), monitor.cpu_overrun())
        };
        feed(2_000);
        let (over, held, overrun) = feed(2_000);
        assert!(held && !overrun);
        // Just short of the grace above the bound: no overrun yet.
        while feed(2_000).0 < over + OVERRUN_GRACE - 2 * SAMPLE {}
        assert!(!monitor.cpu_overrun());
        // Back within the bound restarts the grace.
        for _ in 0..CPU_WINDOW {
            feed(1_000);
        }
        let (again, held, overrun) = feed(2_600);
        assert!(held && !overrun);
        loop {
            let (now, _, overrun) = feed(2_000);
            assert_eq!(
                overrun,
                now >= again + OVERRUN_GRACE,
                "at {:?}",
                now - again
            );
            if overrun {
                break;
            }
        }
        // The overrun stays latched.
        feed(0);
        feed(0);
        assert!(monitor.cpu_overrun() && !monitor.overrun());
    }
}
