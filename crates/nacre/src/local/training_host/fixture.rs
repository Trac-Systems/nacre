//! Reviewed fixture profiles for `work/agent-start` and the host that runs
//! them (spec 13 §7).
//!
//! A trusted local owner lists each profile in `training/profiles.json` and
//! places its exact image beside it as `profile-<image>.bin`. Only listed
//! principals may start a profile. Each start copies the image into a fresh
//! private run directory, checks its digest and runs it as the leader of a
//! new process group with an empty environment, null standard streams, a
//! private scratch directory and no network. Stop, completion, timeout and
//! node shutdown end the whole group and wait until it is empty. A restart
//! ends any group a crashed node left behind before it serves, and runs no
//! fixture while a recorded group may remain (spec 12 §6).

use std::{path::Path, time::Duration};

use nacre_codec::Hash;
use serde::Deserialize;

use crate::agent::runner::{self, Profile, Refusal, Resources};

use super::{super::roots::Root, Code, optional_json};

pub(super) const PROFILES: &str = "profiles.json";
const PROFILE_BYTES: u64 = 64 * 1024;
/// Run directories, one per started job, below the training directory.
#[cfg(target_os = "macos")]
const RUNS: &str = "agents";
/// The largest reviewed image.
const MAX_IMAGE: u64 = 16 * 1024 * 1024;
const MAX_ELAPSED_MS: u64 = 24 * 60 * 60 * 1000;
const MAX_JOBS: u64 = 16;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProfilesFile {
    version: u8,
    profiles: Vec<Entry>,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    label: String,
    principals: Vec<String>,
    image: Hash,
    bytes: u64,
    elapsed_ms: u64,
    drain_ms: u64,
    jobs: u64,
    processes: u64,
    rss: u64,
    scratch: u64,
}

/// One reviewed profile as one principal may start it.
#[derive(Clone, Copy)]
pub(super) struct Approved {
    pub(super) profile: Profile,
    pub(super) limits: runner::Limits,
    pub(super) jobs: u64,
}

impl Approved {
    /// The host account for this profile: `jobs` concurrent runs.
    pub(super) fn capacity(self) -> runner::Limits {
        runner::Limits {
            resources: Resources(self.limits.resources.0.map(|count| count * self.jobs)),
            elapsed: self.limits.elapsed,
        }
    }
}

impl Entry {
    fn valid(&self) -> bool {
        !self.label.is_empty()
            && self.label.len() <= 128
            && self.label != "inert"
            && !self.label.starts_with(super::teacher::PROFILE_PREFIX)
            && !self.principals.is_empty()
            && self
                .principals
                .iter()
                .all(|principal| !principal.is_empty())
            && (1..=MAX_IMAGE).contains(&self.bytes)
            && (1..self.elapsed_ms).contains(&self.drain_ms)
            && self.elapsed_ms <= MAX_ELAPSED_MS
            && (1..=MAX_JOBS).contains(&self.jobs)
            && [self.processes, self.rss]
                .into_iter()
                .all(|limit| (1..=u64::MAX / MAX_JOBS).contains(&limit))
            && self.scratch <= u64::MAX / MAX_JOBS
    }

    fn approved(&self) -> Approved {
        let limits = runner::Limits {
            resources: Resources([self.processes, 1, self.rss, 0, self.scratch]),
            elapsed: Duration::from_millis(self.elapsed_ms),
        };
        let drain = Duration::from_millis(self.drain_ms);
        let mut id = blake3::Hasher::new_derive_key("nacre/local/agent-fixture-profile/v1");
        id.update(&(self.label.len() as u64).to_le_bytes())
            .update(self.label.as_bytes())
            .update(&self.image);
        for word in [
            self.bytes,
            self.elapsed_ms,
            self.drain_ms,
            self.jobs,
            self.processes,
            self.rss,
            self.scratch,
        ] {
            id.update(&word.to_le_bytes());
        }
        Approved {
            profile: Profile {
                id: *id.finalize().as_bytes(),
                image: runner::Image {
                    bytes: self.bytes,
                    digest: self.image,
                },
                data: [0; 32],
                allowed_signals: 0,
                drain,
            },
            limits,
            jobs: self.jobs,
        }
    }
}

/// The reviewed profiles. A missing list has none. A malformed list
/// disables every profile it would name (13:978–993).
fn profiles(root: &Root) -> Result<Vec<Entry>, Code> {
    let Some(file): Option<ProfilesFile> = optional_json(root, PROFILES, PROFILE_BYTES)? else {
        return Ok(Vec::new());
    };
    let mut labels = std::collections::BTreeSet::new();
    if file.version != 1
        || file
            .profiles
            .iter()
            .any(|entry| !entry.valid() || !labels.insert(entry.label.as_str()))
    {
        return Err(Code::Unverified);
    }
    Ok(file.profiles)
}

pub(super) fn reviewed(root: &Root, principal: &str) -> Result<Vec<(String, Approved)>, Code> {
    Ok(profiles(root)?
        .into_iter()
        .filter(|entry| entry.principals.iter().any(|listed| listed == principal))
        .map(|entry| {
            let approved = entry.approved();
            (entry.label, approved)
        })
        .collect())
}

/// The profile `label` if the reviewed list names it for `principal`.
/// An unlisted profile and one listed only for other principals are both
/// refused before any effect.
pub(super) fn approve(root: &Root, principal: &str, label: &str) -> Result<Approved, Code> {
    profiles(root)?
        .into_iter()
        .find(|entry| entry.label == label)
        .filter(|entry| entry.principals.iter().any(|listed| listed == principal))
        .map(|entry| entry.approved())
        .ok_or(Code::PermissionDenied)
}

/// The admitted profile `id`, rechecked against the current reviewed list
/// before the start.
pub(super) fn recheck(root: &Root, principal: &str, id: Hash) -> Result<Approved, Code> {
    profiles(root)?
        .into_iter()
        .filter(|entry| entry.principals.iter().any(|listed| listed == principal))
        .map(|entry| entry.approved())
        .find(|approved| approved.profile.id == id)
        .ok_or(Code::PermissionDenied)
}

#[cfg(target_os = "macos")]
fn hex(id: Hash) -> String {
    blake3::Hash::from_bytes(id).to_hex().to_string()
}

/// Where the training directory lives on disk, checked against the
/// approved descriptor when the node opens. Other hosts run no fixture.
#[derive(Clone)]
pub(super) struct Storage {
    #[cfg(target_os = "macos")]
    training: std::path::PathBuf,
    #[cfg(target_os = "macos")]
    identity: nacre_host::publish::EntryIdentity,
    #[cfg(target_os = "macos")]
    cleanup: std::sync::Arc<native::Cleanup>,
}

impl Storage {
    /// `None` unless `data` holds the opened training directory `root`.
    pub(super) fn checked(root: &Root, data: &Path) -> Option<Self> {
        #[cfg(target_os = "macos")]
        {
            let training = data.join("training");
            let identity = root.identity().ok()?;
            let metadata = std::fs::symlink_metadata(&training).ok()?;
            (metadata.is_dir()
                && nacre_host::publish::EntryIdentity::from_metadata(&metadata) == identity)
                .then(|| Self {
                    training,
                    identity,
                    cleanup: Default::default(),
                })
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = (root, data);
            Some(Self {})
        }
    }

    /// End the groups of runs that a stopped or crashed node left behind,
    /// then remove their run directories. Returns whether every recorded
    /// group is accounted for (spec 12 §6).
    pub(super) fn recover(&self) -> bool {
        #[cfg(target_os = "macos")]
        {
            native::recover(&self.training.join(RUNS), native::DRAIN_GRACE)
        }
        #[cfg(not(target_os = "macos"))]
        {
            true
        }
    }

    /// Another pass over the runs still unaccounted for, without waiting.
    pub(super) fn retry(&self) -> bool {
        #[cfg(target_os = "macos")]
        {
            native::recover(&self.training.join(RUNS), Duration::ZERO)
        }
        #[cfg(not(target_os = "macos"))]
        {
            true
        }
    }

    pub(super) fn retry_cleanup(&self) {
        #[cfg(target_os = "macos")]
        self.cleanup.retry();
    }
}

/// The host for one admitted start of one reviewed profile.
pub(super) struct Host {
    approved: Approved,
    storage: Option<Storage>,
}

impl Host {
    pub(super) fn new(approved: Approved, storage: Option<Storage>) -> Self {
        Self { approved, storage }
    }

    pub(super) fn profile(&self, id: Hash) -> Result<Profile, Refusal> {
        (self.approved.profile.id == id)
            .then_some(self.approved.profile)
            .ok_or(Refusal::Profile)
    }

    /// Copy and open the reviewed image for job `job`.
    pub(super) fn prepare(
        &self,
        job: Hash,
        deadline: runner::Deadline,
    ) -> Result<Prepared, Refusal> {
        let storage = self.storage.as_ref().ok_or(Refusal::Confinement)?;
        #[cfg(target_os = "macos")]
        {
            native::prepare(storage, &self.approved, job, deadline)
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = (storage, job, deadline);
            Err(Refusal::Confinement)
        }
    }

    pub(super) fn start(
        &self,
        prepared: Prepared,
        deadline: runner::Deadline,
    ) -> Result<Tree, runner::StartFailure<Tree>> {
        #[cfg(target_os = "macos")]
        {
            native::start(prepared, &self.approved, deadline)
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = deadline;
            match prepared {}
        }
    }

    pub(super) fn defer_cleanup(&self, tree: Tree, hold: runner::Hold<()>) {
        #[cfg(target_os = "macos")]
        self.storage
            .as_ref()
            .expect("a native fixture tree has storage")
            .cleanup
            .defer((tree, hold));
        #[cfg(not(target_os = "macos"))]
        {
            let _ = hold;
            match tree {}
        }
    }
}

#[cfg(not(target_os = "macos"))]
pub(super) enum Prepared {}

#[cfg(not(target_os = "macos"))]
pub(super) enum Tree {}

#[cfg(not(target_os = "macos"))]
impl runner::Prepared for Prepared {
    fn image(&mut self) -> impl std::io::Read {
        match *self {}
        #[allow(unreachable_code)]
        std::io::empty()
    }

    fn unexpected_handles(&self) -> bool {
        match *self {}
    }
}

#[cfg(not(target_os = "macos"))]
impl runner::Tree for Tree {
    fn sample(&mut self) -> Result<runner::Sample, ()> {
        match *self {}
    }

    fn terminate_and_drain(&mut self, _: std::time::Instant) -> Result<Resources, ()> {
        match *self {}
    }
}

#[cfg(target_os = "macos")]
pub(super) use native::{Prepared, Tree};

#[cfg(target_os = "macos")]
mod native {
    use std::{
        collections::VecDeque,
        fs::{self, File},
        io::{self, Read, Write},
        os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
        path::{Path, PathBuf},
        process::{Child, Command, Stdio},
        sync::{Mutex, MutexGuard, mpsc},
        thread,
        time::{Duration, Instant},
    };

    use nacre_host::group;
    use serde_json::json;

    use super::{Approved, RUNS, Storage, hex};
    use crate::agent::runner::{self, Refusal, Resources};

    const SANDBOX_EXEC: &str = "/usr/bin/sandbox-exec";
    const GROUP: &str = "group.json";
    /// The least time a drain waits for a killed group to empty, even when
    /// the run deadline has passed.
    pub(super) const DRAIN_GRACE: Duration = Duration::from_secs(2);
    const SCRATCH_ENTRIES: usize = 4096;

    #[cfg(test)]
    thread_local! {
        pub(super) static REFUSE_THREAD: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    }

    fn start_thread(task: impl FnOnce() + Send + 'static) -> io::Result<thread::JoinHandle<()>> {
        #[cfg(test)]
        if REFUSE_THREAD.get() {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        thread::Builder::new().spawn(task)
    }

    pub(in super::super) struct Prepared {
        /// Removed with the copy unless the start takes it over.
        run: Option<PathBuf>,
        image: File,
        sandbox: bool,
    }

    /// One running group. Its state stays on the heap so that the start's
    /// failure value stays small.
    pub(in super::super) struct Tree(Box<Run>);

    struct Run {
        child: Child,
        pgid: i32,
        run: PathBuf,
        /// Whether the leader exited successfully, once it has. The leader
        /// stays an unreaped member until the drain, so the group ID cannot
        /// name another group meanwhile.
        exit: Option<bool>,
        reaped: bool,
        /// How long one drain waits for the group to empty.
        drain: Duration,
        peak: Resources,
        watchdog: Option<(mpsc::Sender<()>, thread::JoinHandle<()>)>,
    }

    fn private_dir(path: &Path) -> io::Result<()> {
        fs::DirBuilder::new().mode(0o700).create(path)
    }

    fn checked_training(storage: &Storage) -> Result<(), Refusal> {
        let metadata = fs::symlink_metadata(&storage.training).map_err(|_| Refusal::Host)?;
        if !metadata.is_dir()
            || nacre_host::publish::EntryIdentity::from_metadata(&metadata) != storage.identity
        {
            return Err(Refusal::Confinement);
        }
        Ok(())
    }

    /// The image the reviewed list names, opened without following links.
    fn reviewed_image(storage: &Storage, approved: &Approved) -> Result<File, Refusal> {
        let name = format!("profile-{}.bin", hex(approved.profile.image.digest));
        let file = fs::OpenOptions::new()
            .read(true)
            .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
            .open(storage.training.join(name))
            .map_err(|_| Refusal::Executable)?;
        let metadata = file.metadata().map_err(|_| Refusal::Executable)?;
        if !metadata.is_file()
            || metadata.uid() != nix::unistd::Uid::effective().as_raw()
            || metadata.mode() & 0o022 != 0
        {
            return Err(Refusal::Executable);
        }
        Ok(file)
    }

    fn sandboxed() -> Result<bool, Refusal> {
        match group::sandbox() {
            // Give the group its own sandbox without network or writes
            // outside its scratch directory.
            group::Sandbox::None if Path::new(SANDBOX_EXEC).is_file() => Ok(true),
            // The node's own sandbox already denies network by default and
            // the group inherits it.
            group::Sandbox::DeniesNetwork => Ok(false),
            group::Sandbox::None | group::Sandbox::PermitsNetwork => Err(Refusal::Confinement),
        }
    }

    pub(super) fn prepare(
        storage: &Storage,
        approved: &Approved,
        job: nacre_codec::Hash,
        deadline: runner::Deadline,
    ) -> Result<Prepared, Refusal> {
        let sandbox = sandboxed()?;
        checked_training(storage)?;
        let mut source = reviewed_image(storage, approved)?;
        let runs = storage.training.join(RUNS);
        match private_dir(&runs) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(_) => return Err(Refusal::Host),
        }
        // The program and its working directory use absolute paths.
        let runs = fs::canonicalize(&runs).map_err(|_| Refusal::Host)?;
        let run = runs.join(hex(job));
        // A job ID names one admitted effect, so its run directory is new.
        private_dir(&run).map_err(|_| Refusal::Host)?;
        let copied = (|| {
            private_dir(&run.join("scratch"))?;
            let mut copy = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o700)
                .open(run.join("image"))?;
            let bound = approved.profile.image.bytes + 1;
            io::copy(&mut (&mut source).take(bound), &mut copy)?;
            copy.sync_all()
        })();
        let opened = copied.and_then(|()| {
            fs::OpenOptions::new()
                .read(true)
                .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
                .open(run.join("image"))
        });
        let image = match opened {
            Ok(image) if Instant::now() < deadline.run => image,
            Ok(_) => {
                let _ = fs::remove_dir_all(&run);
                return Err(Refusal::Limit(crate::agent::runner::Resource::Elapsed));
            }
            Err(_) => {
                let _ = fs::remove_dir_all(&run);
                return Err(Refusal::Host);
            }
        };
        Ok(Prepared {
            run: Some(run),
            image,
            sandbox,
        })
    }

    impl runner::Prepared for Prepared {
        fn image(&mut self) -> impl Read {
            &mut self.image
        }

        fn unexpected_handles(&self) -> bool {
            // The child closes every inheritable descriptor itself.
            false
        }
    }

    impl Drop for Prepared {
        fn drop(&mut self) {
            if let Some(run) = &self.run {
                let _ = fs::remove_dir_all(run);
            }
        }
    }

    fn command(run: &Path, sandbox: bool, scratch: &Path) -> Result<Command, Refusal> {
        let image = run.join("image");
        let mut command = if sandbox {
            let path = scratch.to_str().ok_or(Refusal::Confinement)?;
            if path.contains(['"', '\\']) {
                return Err(Refusal::Confinement);
            }
            let mut command = Command::new(SANDBOX_EXEC);
            command
                .arg("-p")
                .arg(format!(
                    "(version 1)(allow default)(deny network*)(deny file-write*)\
                     (allow file-write* (subpath \"{path}\"))"
                ))
                .arg(&image);
            command
        } else {
            Command::new(&image)
        };
        command
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", scratch)
            .env("TMPDIR", scratch)
            .current_dir(scratch)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        Ok(command)
    }

    pub(super) fn start(
        mut prepared: Prepared,
        approved: &Approved,
        deadline: runner::Deadline,
    ) -> Result<Tree, runner::StartFailure<Tree>> {
        use runner::StartFailure::{Refused, Started};

        let run = prepared.run.take().ok_or(Refused(Refusal::Host))?;
        let sandbox = prepared.sandbox;
        drop(prepared);
        let refuse = |cause| {
            let _ = fs::remove_dir_all(&run);
            Refused(cause)
        };
        let mut command = match fs::canonicalize(run.join("scratch"))
            .map_err(|_| Refusal::Host)
            .and_then(|scratch| command(&run, sandbox, &scratch))
        {
            Ok(command) => command,
            Err(cause) => return Err(refuse(cause)),
        };
        let limits = group::Limits {
            cpu_seconds: approved.limits.elapsed.as_secs() + 1,
            file_bytes: approved.limits.resources.0[4],
        };
        // A failed spawn leaves no child: std reaps it before returning.
        let child = match group::spawn(&mut command, limits) {
            Ok(child) => child,
            Err(_) => return Err(refuse(Refusal::Host)),
        };
        let pgid = child.id() as i32;
        let (watchdog, stopped) = mpsc::channel::<()>();
        let end = deadline.end;
        let watching = start_thread(move || {
            // The group ends at the run's exclusive end even if nobody polls.
            if let Err(mpsc::RecvTimeoutError::Timeout) =
                stopped.recv_timeout(end.saturating_duration_since(Instant::now()))
            {
                let _ = group::kill(pgid);
            }
        });
        let mut tree = Tree(Box::new(Run {
            child,
            pgid,
            run,
            exit: None,
            reaped: false,
            drain: approved.profile.drain.max(DRAIN_GRACE),
            peak: Resources::default(),
            watchdog: watching.ok().map(|watching| (watchdog, watching)),
        }));
        // Record the group for a restart after a crash before reporting it.
        let started = group::identity(pgid).map(|identity| identity.started);
        let record = json!({"pgid": pgid, "started": started.map(|(s, u)| [s, u])});
        let recorded = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(tree.0.run.join(GROUP))
            .and_then(|mut file| {
                file.write_all(record.to_string().as_bytes())?;
                file.sync_all()
            });
        if recorded.is_err() || tree.0.watchdog.is_none() {
            return Err(Started(tree));
        }
        if tree.0.sample_group().is_err() {
            return Err(Started(tree));
        }
        Ok(tree)
    }

    fn scratch_bytes(path: &Path) -> io::Result<u64> {
        let mut total = 0u64;
        let mut seen = 0;
        let mut pending = vec![path.to_path_buf()];
        while let Some(dir) = pending.pop() {
            for entry in fs::read_dir(&dir)? {
                seen += 1;
                if seen > SCRATCH_ENTRIES {
                    return Err(io::ErrorKind::FileTooLarge.into());
                }
                let entry = entry?;
                let metadata = entry.metadata()?;
                if metadata.is_dir() {
                    pending.push(entry.path());
                } else {
                    total = total.saturating_add(metadata.len());
                }
            }
        }
        Ok(total)
    }

    impl Run {
        /// The leader's exit, observed without reaping it.
        fn leader_exit(&self) -> Result<Option<bool>, ()> {
            use rustix::process::{Pid, WaitId, WaitIdOptions, waitid};

            let pid = Pid::from_raw(self.pgid).ok_or(())?;
            let options = WaitIdOptions::EXITED | WaitIdOptions::NOHANG | WaitIdOptions::NOWAIT;
            let status = waitid(WaitId::Pid(pid), options).map_err(|_| ())?;
            Ok(status.map(|status| status.exited() && status.exit_status() == Some(0)))
        }

        fn sample_group(&mut self) -> Result<(), ()> {
            if self.exit.is_none() && !self.reaped {
                self.exit = self.leader_exit()?;
            }
            let members = group::members(self.pgid).map_err(|_| ())?;
            let (processes, rss) = match members {
                Some(members) => (
                    members.len() as u64,
                    members
                        .iter()
                        .filter_map(|&pid| group::resident_bytes(pid))
                        .fold(0u64, u64::saturating_add),
                ),
                None => (u64::MAX, 0),
            };
            let scratch = match scratch_bytes(&self.run.join("scratch")) {
                Ok(bytes) => bytes,
                Err(error) if error.kind() == io::ErrorKind::FileTooLarge => u64::MAX,
                Err(_) => return Err(()),
            };
            let sample = Resources([processes, 1, rss, 0, scratch]);
            for (peak, value) in self.peak.0.iter_mut().zip(sample.0) {
                *peak = (*peak).max(value);
            }
            Ok(())
        }

        /// Stop the watchdog and wait for it, so that it never signals the
        /// group ID after the leader is reaped.
        fn stop_watchdog(&mut self) {
            if let Some((watchdog, watching)) = self.watchdog.take() {
                let _ = watchdog.send(());
                let _ = watching.join();
            }
        }

        /// Kill the group and wait until it has no member and its leader
        /// is reaped. A stop must not hold the node until the run's end, so
        /// the wait is the profile's drain time, at least `DRAIN_GRACE`.
        fn drain(&mut self) -> Result<(), ()> {
            let until = Instant::now() + self.drain;
            self.stop_watchdog();
            loop {
                let members = group::members(self.pgid);
                let empty = matches!(&members, Ok(Some(members)) if members.is_empty());
                if self.reaped && empty {
                    return Ok(());
                }
                // The unreaped leader or a listed member keeps the group ID,
                // so the signal reaches no other group.
                if !self.reaped || members.is_ok() {
                    let _ = group::kill(self.pgid);
                }
                if !self.reaped
                    && let Ok(Some(status)) = self.child.try_wait()
                {
                    self.reaped = true;
                    self.exit.get_or_insert(status.success());
                    continue;
                }
                if Instant::now() >= until {
                    return Err(());
                }
                thread::sleep(Duration::from_millis(5));
            }
        }
    }

    impl runner::Tree for Tree {
        fn sample(&mut self) -> Result<runner::Sample, ()> {
            let run = &mut self.0;
            run.sample_group()?;
            Ok(runner::Sample {
                reached: run.peak,
                exit_success: run.exit,
            })
        }

        fn terminate_and_drain(&mut self, _: Instant) -> Result<Resources, ()> {
            let run = &mut self.0;
            run.drain()?;
            let _ = run.sample_group();
            let _ = fs::remove_dir_all(&run.run);
            Ok(run.peak)
        }
    }

    impl Drop for Run {
        fn drop(&mut self) {
            self.stop_watchdog();
        }
    }

    type PendingCleanup = (Tree, runner::Hold<()>);

    /// Shared with the watcher so a stop can forget the job while the
    /// pending cleanup still owns its tree and reservations.
    #[derive(Default)]
    pub(super) struct Cleanup(Mutex<VecDeque<PendingCleanup>>);

    impl Cleanup {
        pub(super) fn defer(&self, pending: PendingCleanup) {
            if let Err(pending) = start_cleanup(pending) {
                self.pending().push_back(pending);
            }
        }

        pub(super) fn retry(&self) {
            let mut queue = self.pending();
            while let Some(pending) = queue.pop_front() {
                if let Err(pending) = start_cleanup(pending) {
                    queue.push_front(pending);
                    break;
                }
            }
        }

        fn pending(&self) -> MutexGuard<'_, VecDeque<PendingCleanup>> {
            self.0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
        }
    }

    fn start_cleanup(pending: PendingCleanup) -> Result<(), PendingCleanup> {
        // Transfer ownership only after the OS has started the worker.
        let (send, receive) = mpsc::channel::<PendingCleanup>();
        let worker = start_thread(move || {
            let Ok((Tree(mut run), hold)) = receive.recv() else {
                return;
            };
            let mut wait = Duration::from_millis(50);
            // Keep the reservations until the group is verified empty.
            while run.drain().is_err() {
                thread::sleep(wait);
                wait = (wait * 2).min(Duration::from_secs(5));
            }
            let _ = fs::remove_dir_all(&run.run);
            // Dropping the hold tells the job's owner (spec 12 §6).
            drop(hold);
        });
        if worker.is_err() {
            return Err(pending);
        }
        send.send(pending).map_err(|error| error.0)
    }

    /// End each recorded group that a stopped or crashed node left running
    /// and remove its run directory once the group is empty. A recorded
    /// leader ID that now names a different process is left alone. Each
    /// group gets up to `wait` to empty. Returns whether every run is
    /// accounted for: a run whose record cannot be read now, or whose group
    /// still has members, stays for a later pass (spec 12 §6).
    pub(super) fn recover(runs: &Path, wait: Duration) -> bool {
        let entries = match fs::read_dir(runs) {
            Ok(entries) => entries,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return true,
            Err(_) => return false,
        };
        let mut accounted = true;
        for entry in entries {
            let Ok(entry) = entry else {
                accounted = false;
                continue;
            };
            let run = entry.path();
            let ended = match fs::read(run.join(GROUP)) {
                Ok(record) => ended(&record, wait),
                // A crash before the record leaves no group to end (spec 12 §6).
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                    ) =>
                {
                    true
                }
                // The record may still name a running group.
                Err(_) => false,
            };
            if ended {
                let _ = fs::remove_dir_all(&run);
            } else {
                accounted = false;
            }
        }
        accounted
    }

    /// Whether the group that `record` names is gone, after ending it while
    /// it is still the run's. A record cut short names no group.
    fn ended(record: &[u8], wait: Duration) -> bool {
        let Ok(recorded) = serde_json::from_slice::<serde_json::Value>(record) else {
            return true;
        };
        let Some(pgid) = recorded["pgid"]
            .as_i64()
            .and_then(|pgid| i32::try_from(pgid).ok())
            .filter(|&pgid| pgid > 1)
        else {
            return true;
        };
        let started = recorded["started"]
            .as_array()
            .and_then(|pair| Some((pair.first()?.as_u64()?, pair.get(1)?.as_u64()?)));
        let ours = match group::identity(pgid) {
            // The recorded leader is still a member, possibly unreaped.
            Some(leader) => leader.pgid == pgid as u32 && started == Some(leader.started),
            // Without its leader the group keeps its ID until empty.
            None => true,
        };
        if !ours {
            return true;
        }
        let until = Instant::now() + wait;
        loop {
            let _ = group::kill(pgid);
            match group::members(pgid) {
                Ok(Some(members)) if members.is_empty() => return true,
                _ if Instant::now() >= until => return false,
                _ => thread::sleep(Duration::from_millis(5)),
            }
        }
    }
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use std::{
        fs,
        io::{Read, Write},
        os::unix::fs::{DirBuilderExt, OpenOptionsExt},
        path::{Path, PathBuf},
        process::{Command, Stdio},
        thread,
        time::{Duration, Instant},
    };

    use nacre_host::group;
    use serde_json::json;

    use super::{Approved, Host, PROFILES, Storage, approve, hex, recheck};
    use crate::{
        agent::runner::{self, Prepared as _, Tree as _},
        local::{manifest::schema::Code, roots::Root},
    };

    /// Records its pids, then reports any write outside its scratch.
    const WAITING: &[u8] = b"#!/bin/sh\nsleep 600 &\n\
        if (echo leaked > ../outside) 2>/dev/null; then echo leaked > escaped; fi\n\
        env > environment\necho \"$$ $!\" > pids.next\nmv pids.next pids\nwait\n";
    const QUICK: &[u8] = b"#!/bin/sh\nsleep 600 &\necho \"$$ $!\" > pids.next\nmv pids.next pids\n";

    struct Scratch(PathBuf);

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn private_file(path: &Path, bytes: &[u8]) {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)
            .unwrap();
        file.write_all(bytes).unwrap();
    }

    fn entry(label: &str, principals: &[&str], image: &[u8]) -> serde_json::Value {
        json!({
            "label":label,"principals":principals,"image":*blake3::hash(image).as_bytes(),
            "bytes":image.len(),"elapsed_ms":30_000,"drain_ms":1000,"jobs":2,
            "processes":8,"rss":1u64 << 30,"scratch":4096,
        })
    }

    fn profiles(training: &Path, entries: &[serde_json::Value]) {
        private_file(
            &training.join(PROFILES),
            json!({"version":1,"profiles":entries})
                .to_string()
                .as_bytes(),
        );
    }

    fn deadline() -> runner::Deadline {
        let now = Instant::now();
        runner::Deadline {
            run: now + Duration::from_secs(25),
            end: now + Duration::from_secs(30),
        }
    }

    fn pids(run: &Path) -> [i32; 2] {
        let until = Instant::now() + Duration::from_secs(30);
        loop {
            if let Ok(text) = fs::read_to_string(run.join("scratch/pids")) {
                let pids: Vec<i32> = text
                    .split_whitespace()
                    .map(|p| p.parse().unwrap())
                    .collect();
                return pids.try_into().unwrap();
            }
            assert!(
                Instant::now() < until,
                "the fixture never recorded its pids"
            );
            thread::sleep(Duration::from_millis(10));
        }
    }

    fn alive(pid: i32) -> bool {
        rustix::process::test_kill_process(rustix::process::Pid::from_raw(pid).unwrap()).is_ok()
    }

    fn start(host: &Host, job: u8) -> (super::Tree, PathBuf) {
        let mut prepared = host.prepare([job; 32], deadline()).unwrap();
        let mut copy = Vec::new();
        prepared.image().read_to_end(&mut copy).unwrap();
        assert_eq!(
            blake3::hash(&copy).as_bytes(),
            &host.approved.profile.image.digest
        );
        let tree = match host.start(prepared, deadline()) {
            Ok(tree) => tree,
            Err(_) => panic!("the fixture did not start"),
        };
        (tree, tree_run(&host.storage, job))
    }

    fn tree_run(storage: &Option<Storage>, job: u8) -> PathBuf {
        let runs = storage.as_ref().unwrap().training.join("agents");
        fs::canonicalize(runs).unwrap().join(hex([job; 32]))
    }

    fn reviewed_host() -> (Scratch, Host) {
        const SHORT_WAITING: &[u8] = b"#!/bin/sh\nsleep 5 &\n\
            echo \"$$ $!\" > pids.next\nmv pids.next pids\nwait\n";
        let base = std::env::temp_dir().canonicalize().unwrap().join(format!(
            "nacre-isolated-job-{}-{}",
            std::process::id(),
            blake3::hash(&rand_bytes()).to_hex()
        ));
        fs::DirBuilder::new().mode(0o700).create(&base).unwrap();
        let training = base.join("training");
        fs::DirBuilder::new().mode(0o700).create(&training).unwrap();
        let root = Root::test_approved(&base).open_dir("training").unwrap();
        profiles(&training, &[entry("fixture", &["alice"], SHORT_WAITING)]);
        let approved = approve(&root, "alice", "fixture").unwrap();
        private_file(
            &training.join(format!(
                "profile-{}.bin",
                hex(approved.profile.image.digest)
            )),
            SHORT_WAITING,
        );
        let storage = Storage::checked(&root, &base).unwrap();
        (Scratch(base), Host::new(approved, Some(storage)))
    }

    #[test]
    fn isolated_job_watchdog_thread_failure() {
        let (_scratch, host) = reviewed_host();
        let deadline = deadline();
        let prepared = host.prepare([1; 32], deadline).unwrap();
        super::native::REFUSE_THREAD.set(true);
        let result = host.start(prepared, deadline);
        super::native::REFUSE_THREAD.set(false);
        let Err(runner::StartFailure::Started(mut tree)) = result else {
            panic!("a failed watchdog must return the started tree");
        };
        let run = tree_run(&host.storage, 1);
        assert!(run.join("group.json").is_file());
        let [leader, descendant] = pids(&run);
        tree.terminate_and_drain(deadline.end).unwrap();
        assert!(!run.exists());
        assert!(!alive(leader));
        assert!(!alive(descendant));
    }

    #[test]
    fn isolated_job_cleanup_thread_failure() {
        let (_scratch, host) = reviewed_host();
        let (tree, run) = start(&host, 1);
        let [leader, descendant] = pids(&run);
        let (hold, released) = runner::test_hold(host.approved.limits);
        let storage = host.storage.clone().unwrap();
        super::native::REFUSE_THREAD.set(true);
        host.defer_cleanup(tree, hold);
        drop(host);
        storage.retry_cleanup();
        assert!(!released.done());
        assert!(run.join("group.json").is_file());
        super::native::REFUSE_THREAD.set(false);
        storage.retry_cleanup();

        let until = Instant::now() + Duration::from_secs(10);
        while !released.done() {
            assert!(Instant::now() < until, "the deferred drain did not finish");
            thread::sleep(Duration::from_millis(10));
        }
        assert!(!run.exists());
        assert!(!alive(leader));
        assert!(!alive(descendant));
    }

    /// Reviewed profiles, one process group per run, its
    /// drain and the restart recovery of a group a crashed node left.
    #[test]
    fn isolated_job_host() {
        let base = std::env::temp_dir().canonicalize().unwrap().join(format!(
            "nacre-isolated-job-{}-{}",
            std::process::id(),
            blake3::hash(&rand_bytes()).to_hex()
        ));
        fs::DirBuilder::new().mode(0o700).create(&base).unwrap();
        let _scratch = Scratch(base.clone());
        let training = base.join("training");
        fs::DirBuilder::new().mode(0o700).create(&training).unwrap();
        let root = Root::test_approved(&base).open_dir("training").unwrap();

        // Admission refuses unlisted and other principals' profiles and
        // disables all of them for a malformed list.
        assert_eq!(
            approve(&root, "alice", "fixture").err(),
            Some(Code::PermissionDenied)
        );
        let listed = [
            entry("fixture", &["alice"], WAITING),
            entry("quick", &["alice"], QUICK),
        ];
        for malformed in [
            vec![entry("inert", &["alice"], WAITING)],
            vec![listed[0].clone(), listed[0].clone()],
            vec![{
                let mut entry = listed[0].clone();
                entry["drain_ms"] = json!(30_000);
                entry
            }],
            vec![{
                let mut entry = listed[0].clone();
                entry["principals"] = json!([]);
                entry
            }],
        ] {
            profiles(&training, &malformed);
            assert_eq!(
                approve(&root, "alice", "fixture").err(),
                Some(Code::Unverified)
            );
        }
        profiles(&training, &listed);
        let approved = approve(&root, "alice", "fixture").unwrap();
        for (principal, label) in [("bob", "fixture"), ("alice", "absent")] {
            assert_eq!(
                approve(&root, principal, label).err(),
                Some(Code::PermissionDenied)
            );
        }
        let id = approved.profile.id;
        assert!(recheck(&root, "alice", id).is_ok());
        assert_eq!(
            recheck(&root, "bob", id).err(),
            Some(Code::PermissionDenied)
        );
        let quick = approve(&root, "alice", "quick").unwrap();
        assert_ne!(quick.profile.id, id);
        assert_eq!(approved.capacity().resources.0, [16, 2, 2 << 30, 0, 8192]);

        let storage = Storage::checked(&root, &base).unwrap();
        assert!(Storage::checked(&root, &training).is_none());
        let host = |approved: Approved| Host::new(approved, Some(storage.clone()));

        // A missing image is refused before any run directory exists.
        assert!(matches!(
            host(approved).prepare([1; 32], deadline()),
            Err(runner::Refusal::Executable)
        ));
        assert!(!training.join("agents").join(hex([1; 32])).exists());
        for (bytes, approved) in [(WAITING, approved), (QUICK, quick)] {
            let name = format!("profile-{}.bin", hex(approved.profile.image.digest));
            private_file(&training.join(name), bytes);
        }

        // A waiting fixture runs as its own group in a private scratch
        // directory with a cleared environment and no writes outside it.
        let waiting = host(approved);
        let (mut tree, run) = start(&waiting, 2);
        let [leader, child] = pids(&run);
        assert!(alive(leader) && alive(child));
        let sample = tree.sample().unwrap();
        assert_eq!(sample.exit_success, None);
        assert!(sample.reached.0[0] >= 2, "{:?}", sample.reached);
        assert_eq!(sample.reached.0[1], 1);
        assert!(sample.reached.0[2] > 0);
        let recorded: serde_json::Value =
            serde_json::from_slice(&fs::read(run.join("group.json")).unwrap()).unwrap();
        assert_eq!(recorded["pgid"], leader);
        let environment = fs::read_to_string(run.join("scratch/environment")).unwrap();
        let mut names: Vec<_> = environment
            .lines()
            .filter_map(|line| line.split_once('=').map(|(name, _)| name))
            .filter(|name| !matches!(*name, "PWD" | "SHLVL" | "_" | "OLDPWD"))
            .collect();
        names.sort_unstable();
        assert_eq!(names, ["HOME", "PATH", "TMPDIR"], "{environment}");
        if group::sandbox() == group::Sandbox::None {
            assert!(!run.join("outside").exists());
            assert!(!run.join("scratch/escaped").exists());
        }
        let reached = tree.terminate_and_drain(Instant::now()).unwrap();
        assert!(reached.0[0] >= 2);
        assert!(!alive(leader) && !alive(child));
        assert!(!run.exists());

        // A leader that exits successfully leaves a child that the drain ends.
        let (mut tree, run) = start(&host(quick), 3);
        let [_, child] = pids(&run);
        let until = Instant::now() + Duration::from_secs(30);
        while tree.sample().unwrap().exit_success.is_none() {
            assert!(Instant::now() < until, "the quick fixture never exited");
            thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(tree.sample().unwrap().exit_success, Some(true));
        assert!(alive(child));
        tree.terminate_and_drain(Instant::now()).unwrap();
        assert!(!alive(child));
        assert!(!run.exists());

        // A node that stops without draining leaves the group running. The
        // next open ends it and removes its run directory.
        let (tree, run) = start(&waiting, 4);
        let [leader, child] = pids(&run);
        drop(tree);
        // This process stays the leader's parent, so reap it as launchd
        // would after a crash.
        let reaper = thread::spawn(move || {
            let pid = rustix::process::Pid::from_raw(leader).unwrap();
            let _ = rustix::process::waitpid(Some(pid), rustix::process::WaitOptions::empty());
        });
        assert!(alive(leader) && alive(child));

        // A record whose leader ID now names another process is left alone.
        let mut other = Command::new("/bin/sleep")
            .arg("600")
            .stdin(Stdio::null())
            .spawn()
            .unwrap();
        let stale = tree_run(&Some(storage.clone()), 5);
        fs::DirBuilder::new().mode(0o700).create(&stale).unwrap();
        private_file(
            &stale.join("group.json"),
            json!({"pgid":other.id(),"started":[1, 2]})
                .to_string()
                .as_bytes(),
        );
        assert!(storage.recover());
        reaper.join().unwrap();
        assert!(!alive(child));
        assert!(!run.exists());
        assert!(!stale.exists());
        assert!(
            other.try_wait().unwrap().is_none(),
            "an unrelated process was killed"
        );
        other.kill().unwrap();
        other.wait().unwrap();
    }

    /// A record that cannot be read now may still name a
    /// live group. Recovery keeps it and ends the group on a later pass,
    /// once the record reads again.
    #[test]
    fn isolated_job_unread_record() {
        use std::os::unix::{fs::PermissionsExt, process::CommandExt};

        let base = std::env::temp_dir().canonicalize().unwrap().join(format!(
            "nacre-isolated-record-{}-{}",
            std::process::id(),
            blake3::hash(&rand_bytes()).to_hex()
        ));
        fs::DirBuilder::new().mode(0o700).create(&base).unwrap();
        let _scratch = Scratch(base.clone());
        let training = base.join("training");
        fs::DirBuilder::new().mode(0o700).create(&training).unwrap();
        fs::DirBuilder::new()
            .mode(0o700)
            .create(training.join("agents"))
            .unwrap();
        let root = Root::test_approved(&base).open_dir("training").unwrap();
        let storage = Storage::checked(&root, &base).unwrap();

        // A group this test leads, as a crashed node recorded it.
        let mut leader = Command::new("/bin/sleep")
            .arg("600")
            .process_group(0)
            .stdin(Stdio::null())
            .spawn()
            .unwrap();
        let pgid = leader.id() as i32;
        let started = group::identity(pgid).unwrap().started;
        let run = tree_run(&Some(storage.clone()), 6);
        fs::DirBuilder::new().mode(0o700).create(&run).unwrap();
        let record = run.join("group.json");
        private_file(
            &record,
            json!({"pgid":pgid,"started":[started.0, started.1]})
                .to_string()
                .as_bytes(),
        );
        fs::set_permissions(&record, fs::Permissions::from_mode(0o000)).unwrap();
        assert!(fs::read(&record).is_err(), "the record still reads");

        assert!(!storage.recover());
        assert!(!storage.retry());
        assert!(
            record.exists(),
            "recovery removed a record it could not read"
        );
        assert!(
            leader.try_wait().unwrap().is_none(),
            "recovery ended a group it could not read"
        );

        fs::set_permissions(&record, fs::Permissions::from_mode(0o600)).unwrap();
        let reaper = thread::spawn(move || leader.wait().unwrap());
        let until = Instant::now() + Duration::from_secs(30);
        while !storage.recover() {
            assert!(Instant::now() < until, "the readable record stayed");
        }
        assert!(!run.exists());
        assert!(!reaper.join().unwrap().success());
    }

    fn rand_bytes() -> [u8; 16] {
        let mut bytes = [0; 16];
        getrandom::fill(&mut bytes).unwrap();
        bytes
    }
}
