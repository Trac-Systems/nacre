//! Blind relay limits from a node's own config, and the relay-only service
//! (11 §7): `nacre relay serve`, `nacre relay status` and `nacre relay key`.
//!
//! The service runs only the transport with a serving blind relay: no
//! chain, no wallet, no model and no scoring. Its data folder holds its
//! persistent swarm key (`keys/swarm.key`, created on first start, mode
//! 0600), an optional `relay.json` with the same limits as a node in relay
//! mode 2, a lock held while it runs and the counts it publishes for
//! `relay status`. A relay forwards end-to-end encrypted Noise streams; it
//! never reads, stores or logs what it forwards.

use std::{ffi::OsString, io, path::PathBuf, process::ExitCode};

use nacre_p2p::RelayLimits;

use super::{
    codec::{Value, decode_document},
    manifest::schema::Code,
    private,
    roots::Root,
};
use crate::failure::Failure;

/// The limits file, in a node's config directory and in a relay's data folder.
pub(super) const CONFIG: &str = "relay.json";
const SHAPE: &str = "{version:U,max_sessions?:U,max_sessions_per_client?:U,\
    session_bytes_per_second?:U,total_bytes_per_second?:U,idle_timeout_seconds?:U}";
const MAX_BYTES: u64 = 4096;

fn invalid() -> Failure {
    Failure::StatusRead {
        code: Code::InvalidArgument,
        message: "The relay limits file is invalid.",
        hint: "Write version 1 to relay.json with optional positive max_sessions, \
               max_sessions_per_client, session_bytes_per_second, total_bytes_per_second and \
               idle_timeout_seconds (10 or more). A client's sessions and rate stay within \
               the totals."
            .into(),
    }
}

/// Limits from a `relay.json` document; absent fields keep the defaults.
fn parse_limits(raw: &[u8]) -> Option<RelayLimits> {
    let Ok(Value::Object(fields)) = decode_document(raw, SHAPE) else {
        return None;
    };
    if fields.get("version") != Some(&Value::Integer(1)) {
        return None;
    }
    let defaults = RelayLimits::default();
    let field = |name, default: u32| match fields.get(name) {
        None => Some(default),
        Some(value) => value.as_u32().filter(|value| *value > 0),
    };
    let limits = RelayLimits {
        max_sessions: field("max_sessions", defaults.max_sessions)?,
        max_sessions_per_client: field(
            "max_sessions_per_client",
            defaults.max_sessions_per_client,
        )?,
        session_bytes_per_second: field(
            "session_bytes_per_second",
            defaults.session_bytes_per_second,
        )?,
        total_bytes_per_second: field("total_bytes_per_second", defaults.total_bytes_per_second)?,
        idle_timeout_ms: field("idle_timeout_seconds", defaults.idle_timeout_ms / 1000)?
            .checked_mul(1000)?,
    };
    limits.check().ok().map(|()| limits)
}

/// The relay limits in the node's config directory. An absent file keeps
/// the defaults. A file that cannot be read or checked refuses the start:
/// a limit the operator wrote is never silently dropped.
pub(super) fn node_limits(config: &Root) -> Result<RelayLimits, Failure> {
    match private::read_config(config, CONFIG, MAX_BYTES) {
        Ok(raw) => parse_limits(&raw).ok_or_else(invalid),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(RelayLimits::default()),
        Err(error) => Err(Failure::startup_io(error, invalid())),
    }
}

const USAGE: Failure = Failure::Usage(
    "Expected relay serve --data DIR [--port PORT], relay status --data DIR or relay key --data DIR.",
);

/// `nacre relay …`, or `None` for another command.
pub(crate) fn command(args: &[OsString], json: bool) -> Option<ExitCode> {
    if args.first().is_none_or(|word| word != "relay") {
        return None;
    }
    let result = match args.get(1).and_then(|word| word.to_str()) {
        Some(name @ ("serve" | "status" | "key")) => Options::parse(&args[2..], name == "serve")
            .and_then(|options| match name {
                "serve" => service::serve(&options, json).map(|()| ExitCode::SUCCESS),
                "status" => service::status(&options.data, json),
                _ => service::key(&options.data, json),
            }),
        _ => Err(USAGE),
    };
    Some(result.unwrap_or_else(|failure| failure.report(json)))
}

struct Options {
    data: PathBuf,
    #[cfg_attr(
        windows,
        allow(dead_code, reason = "The relay-only service runs on Unix hosts")
    )]
    port: Option<u16>,
}

impl Options {
    fn parse(args: &[OsString], serve: bool) -> Result<Self, Failure> {
        let (pairs, extra) = args.as_chunks::<2>();
        let mut data = None;
        let mut port = None;
        for [flag, value] in pairs {
            let value = value.to_str().filter(|value| {
                !value.is_empty() && !value.starts_with('-') && !value.contains('\0')
            });
            match (flag.to_str(), value) {
                (Some("--data"), Some(value)) if data.is_none() => {
                    data = Some(PathBuf::from(value))
                }
                (Some("--port"), Some(value)) if serve && port.is_none() => {
                    port = Some(
                        value
                            .parse::<u16>()
                            .ok()
                            .filter(|port| *port != 0)
                            .ok_or(Failure::Usage("Expected a UDP port from 1 to 65535."))?,
                    );
                }
                _ => return Err(USAGE),
            }
        }
        match (data, extra.is_empty()) {
            (Some(data), true) => Ok(Self { data, port }),
            _ => Err(USAGE),
        }
    }
}

#[cfg(unix)]
mod service {
    use std::{
        fs::{self, DirBuilder, File, OpenOptions, TryLockError},
        io::Read,
        os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
        path::Path,
        process::{Child, Command, Stdio},
        thread,
        time::{Duration, Instant},
    };

    use super::*;
    use crate::failure::{self, JsonString};

    /// The status a running relay publishes every few seconds.
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub(super) struct Published {
        version: u32,
        pub(super) port: Option<u16>,
        sessions: u64,
        clients: u64,
        bytes: u64,
        #[allow(dead_code, reason = "Written for operators reading the file")]
        updated_ms: u64,
    }

    fn unavailable(message: &'static str, hint: &str) -> Failure {
        Failure::StatusRead {
            code: Code::Unavailable,
            message,
            hint: hint.into(),
        }
    }

    const LOCK: &str = "relay.lock";
    const GATE: &str = "start.lock";
    const LOCK_WAIT: Duration = Duration::from_secs(2);
    const STATUS: &str = "status.json";
    /// A loopback DHT for tests only: every entry must be 127.0.0.1.
    const TEST_BOOTSTRAP: &str = "NACRE_TEST_RELAY_BOOTSTRAP";

    fn data_failure(error: io::Error) -> Failure {
        Failure::startup_io(
            error,
            Failure::StatusRead {
                code: Code::InvalidArgument,
                message: "The relay data folder is unavailable.",
                hint: "Give --data an existing or new folder that only this user can open (mode \
                       0700)."
                    .into(),
            },
        )
    }

    /// Create the folder if it is missing, then require a private folder
    /// of this user.
    fn prepare(path: &Path) -> io::Result<PathBuf> {
        match DirBuilder::new().mode(0o700).create(path) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error),
        }
        let path = path.canonicalize()?;
        let stat = fs::metadata(&path)?;
        if !stat.is_dir()
            || stat.uid() != rustix::process::geteuid().as_raw()
            || stat.mode() & 0o077 != 0
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "the relay data folder must be a private folder (0700) of this user",
            ));
        }
        Ok(path)
    }

    fn existing(path: &Path) -> Result<PathBuf, Failure> {
        let path = path.canonicalize().map_err(data_failure)?;
        if !fs::metadata(&path).map_err(data_failure)?.is_dir() {
            return Err(data_failure(io::ErrorKind::NotADirectory.into()));
        }
        Ok(path)
    }

    fn open_lock(data: &Path, name: &str) -> io::Result<File> {
        OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
            .open(data.join(name))
    }

    pub(super) fn lock_file(data: &Path) -> io::Result<File> {
        open_lock(data, LOCK)
    }

    /// A starting relay takes the folder lock and removes the previous
    /// run's status while it holds this gate, and `relay status` reads under
    /// it: a new run never shows the previous run's port or counts.
    pub(super) fn gate(data: &Path) -> io::Result<File> {
        open_lock(data, GATE)
    }

    /// Whether a relay runs, and the status it published, read together
    /// under the start gate.
    pub(super) fn view(data: &Path) -> io::Result<(bool, Option<Published>)> {
        let gate = gate(data)?;
        gate.lock_shared()?;
        let running = running(data)?;
        Ok((running, running.then(|| published(data)).flatten()))
    }

    /// Whether a relay holds this folder's lock now.
    pub(super) fn running(data: &Path) -> io::Result<bool> {
        let file = match File::open(data.join(LOCK)) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(error) => return Err(error),
        };
        match file.try_lock_shared() {
            Ok(()) => Ok(false),
            Err(TryLockError::WouldBlock) => Ok(true),
            Err(TryLockError::Error(error)) => Err(error),
        }
    }

    fn limits(data: &Path) -> Result<RelayLimits, Failure> {
        match fs::read(data.join(CONFIG)) {
            Ok(raw) if raw.len() as u64 <= MAX_BYTES => parse_limits(&raw).ok_or_else(invalid),
            Ok(_) => Err(invalid()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(RelayLimits::default()),
            Err(error) => Err(Failure::startup_io(error, invalid())),
        }
    }

    /// The folder's lock for this run. `relay status` holds it shared for a
    /// moment, so a busy lock is retried briefly; a running relay holds it
    /// for its whole life.
    fn exclusive(lock: &File) -> Result<(), Failure> {
        let deadline = Instant::now() + LOCK_WAIT;
        loop {
            match lock.try_lock() {
                Ok(()) => return Ok(()),
                Err(TryLockError::WouldBlock) if Instant::now() < deadline => {
                    thread::sleep(Duration::from_millis(50));
                }
                Err(TryLockError::WouldBlock) => {
                    return Err(unavailable(
                        "Another relay uses this data folder.",
                        "Stop it first, or give this relay its own --data folder.",
                    ));
                }
                Err(TryLockError::Error(error)) => return Err(data_failure(error)),
            }
        }
    }

    /// Start the serving child with its own copy of the folder lock: the
    /// lock lasts until the child stopped, even if this process is killed
    /// first, so that two relays never run on one folder.
    pub(super) fn spawn_holding(lock: &File, command: &mut Command) -> io::Result<Child> {
        use rustix::io::{FdFlags, fcntl_getfd, fcntl_setfd};
        let flags = fcntl_getfd(lock)?;
        fcntl_setfd(lock, flags - FdFlags::CLOEXEC)?;
        let child = command.spawn();
        fcntl_setfd(lock, flags)?;
        child
    }

    /// The JSON data for the serving child's one line, or `None` for any
    /// other line, which a JSON reader never sees.
    pub(super) fn serving_json(line: &str) -> Option<String> {
        let port: u16 = line
            .strip_prefix("Relay serving on UDP port ")?
            .trim_end()
            .parse()
            .ok()?;
        Some(format!(r#"{{"serving":true,"port":{port}}}"#))
    }

    pub(super) fn serve(options: &Options, json: bool) -> Result<(), Failure> {
        let data = prepare(&options.data).map_err(data_failure)?;
        let lock = lock_file(&data).map_err(data_failure)?;
        let gate = gate(&data).map_err(data_failure)?;
        gate.lock().map_err(data_failure)?;
        exclusive(&lock)?;
        // The previous run's counts are not this run's: status shows no port
        // until the new transport publishes.
        match fs::remove_file(data.join(STATUS)) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(data_failure(error)),
        }
        drop(gate);
        let limits = limits(&data)?;
        let missing = || {
            unavailable(
                "The relay transport runtime is missing.",
                "Reinstall nacre so that its bundled transport runtime is present.",
            )
        };
        let executable = std::env::current_exe().map_err(|_| missing())?;
        let runtime = crate::bundle::sidecar_dir(&executable).map_err(|_| missing())?;
        let (bare, script) = (runtime.path.join("bare"), runtime.path.join("main.js"));
        if !bare.is_file() || !script.is_file() {
            return Err(missing());
        }
        let mut command = Command::new(&bare);
        command
            .arg(&script)
            .env_clear()
            .env("NACRE_RELAY_SERVICE", "1")
            .env("NACRE_RELAY_DATA_DIR", &data)
            .env(nacre_p2p::relay::LIMITS_ENVIRONMENT, limits.environment())
            .stdin(Stdio::piped())
            .stdout(if json {
                Stdio::piped()
            } else {
                Stdio::inherit()
            })
            .stderr(Stdio::null());
        if let Some(port) = options.port {
            command.env("NACRE_RELAY_PORT", port.to_string());
        }
        if let Some(bootstrap) = std::env::var_os(TEST_BOOTSTRAP) {
            command.env("NACRE_RELAY_BOOTSTRAP", bootstrap);
        }
        let mut child = spawn_holding(&lock, &mut command).map_err(|_| missing())?;
        // With --json, stdout carries only JSON: the serving line becomes
        // one success envelope and the child's other text is dropped.
        let output = child.stdout.take().map(|stdout| {
            thread::spawn(move || {
                use std::io::BufRead;
                for line in io::BufReader::new(stdout).lines() {
                    let Ok(line) = line else { break };
                    if let Some(data) = serving_json(&line) {
                        let _ = failure::success_json(data);
                    }
                }
            })
        });
        // The child stops when this pipe closes, also if this process is killed.
        let stdin = child.stdin.take();
        let status = child.wait();
        drop(stdin);
        if let Some(output) = output {
            let _ = output.join();
        }
        drop(lock);
        match status {
            Ok(status) if status.success() => Ok(()),
            _ => Err(unavailable(
                "The relay transport stopped.",
                "Check that the UDP port is free and the network is reachable, then start the \
                 relay again.",
            )),
        }
    }

    fn published(data: &Path) -> Option<Published> {
        let mut file = OpenOptions::new()
            .read(true)
            .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
            .open(data.join(STATUS))
            .ok()?;
        let mut raw = Vec::new();
        (&mut file).take(MAX_BYTES + 1).read_to_end(&mut raw).ok()?;
        let published: Published = serde_json::from_slice(&raw).ok()?;
        (raw.len() as u64 <= MAX_BYTES && published.version == 1).then_some(published)
    }

    fn public_key(data: &Path) -> io::Result<Option<String>> {
        match nacre_p2p::transport_public_key(data) {
            Ok(key) => Ok(Some(crate::local::network::hex(&key))),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error),
        }
    }

    pub(super) fn status(data: &Path, json: bool) -> Result<ExitCode, Failure> {
        let data = existing(data)?;
        let (running, live) = view(&data).map_err(data_failure)?;
        let key = public_key(&data).map_err(data_failure)?;
        let port = live.as_ref().and_then(|status| status.port);
        let [sessions, clients, bytes] = live.as_ref().map_or([0; 3], |status| {
            [status.sessions, status.clients, status.bytes]
        });
        Ok(if json {
            let key = key
                .as_deref()
                .map_or_else(|| "null".to_owned(), |key| format!("\"{key}\""));
            let port = port.map_or_else(|| "null".to_owned(), |port| port.to_string());
            failure::success_json(format_args!(
                r#"{{"running":{running},"key":{key},"port":{port},"sessions":{sessions},"clients":{clients},"bytes":{bytes}}}"#
            ))
        } else {
            let port = port.map_or_else(|| "none".to_owned(), |port| port.to_string());
            failure::success(
                &format!(
                    "Relay: {}\nUDP port: {port}\nRelayed sessions: {sessions}\nClients: \
                     {clients}\nForwarded bytes: {bytes}\n",
                    if running { "running" } else { "stopped" },
                ),
                false,
            )
        })
    }

    pub(super) fn key(data: &Path, json: bool) -> Result<ExitCode, Failure> {
        let data = existing(data)?;
        let key = public_key(&data).map_err(data_failure)?.ok_or_else(|| {
            unavailable(
                "This relay has no key yet.",
                "Start it once with nacre relay serve --data DIR; it creates its key.",
            )
        })?;
        Ok(if json {
            failure::success_json(format_args!(r#"{{"key":{}}}"#, JsonString(&key)))
        } else {
            failure::success(&format!("{key}\n"), false)
        })
    }
}

/// The relay-only service runs on Unix hosts.
#[cfg(windows)]
mod service {
    use std::path::Path;

    use super::*;

    pub(super) fn serve(_: &Options, _: bool) -> Result<(), Failure> {
        Err(Failure::Unsupported)
    }

    pub(super) fn status(_: &Path, _: bool) -> Result<ExitCode, Failure> {
        Err(Failure::Unsupported)
    }

    pub(super) fn key(_: &Path, _: bool) -> Result<ExitCode, Failure> {
        Err(Failure::Unsupported)
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;

    /// A private folder for one test.
    #[cfg(unix)]
    fn folder(name: &str) -> PathBuf {
        use std::os::unix::fs::DirBuilderExt;
        let path = std::env::temp_dir().join(format!(
            "nacre-relay-{name}-{}-{:016x}",
            std::process::id(),
            getrandom::u64().unwrap()
        ));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .unwrap();
        path.canonicalize().unwrap()
    }

    #[cfg(unix)]
    #[test]
    fn serve_json_keeps_only_the_serving_line() {
        assert_eq!(
            service::serving_json("Relay serving on UDP port 49737").as_deref(),
            Some(r#"{"serving":true,"port":49737}"#)
        );
        for other in [
            "Relay startup failed",
            "Relay serving on UDP port null",
            "Relay serving on UDP port 70000",
            "",
        ] {
            assert_eq!(service::serving_json(other), None, "{other}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn status_never_shows_the_previous_run_as_the_new_one() {
        let data = folder("status");
        std::fs::write(
            data.join("status.json"),
            br#"{"version":1,"port":4000,"sessions":3,"clients":2,"bytes":9,"updated_ms":1}"#,
        )
        .unwrap();
        // A new run took the folder and has not yet removed the old status.
        let gate = service::gate(&data).unwrap();
        gate.lock().unwrap();
        let lock = service::lock_file(&data).unwrap();
        lock.try_lock().unwrap();
        let reader = {
            let data = data.clone();
            std::thread::spawn(move || {
                let (running, live) = service::view(&data).unwrap();
                (running, live.and_then(|live| live.port))
            })
        };
        std::thread::sleep(std::time::Duration::from_millis(300));
        assert!(!reader.is_finished(), "status read the previous run's file");
        std::fs::remove_file(data.join("status.json")).unwrap();
        drop(gate);
        assert_eq!(reader.join().unwrap(), (true, None));
        drop(lock);
        std::fs::remove_dir_all(&data).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn the_folder_lock_lasts_until_the_serving_child_stopped() {
        let data = folder("lock");
        let lock = service::lock_file(&data).unwrap();
        lock.try_lock().unwrap();
        let mut command = std::process::Command::new("/bin/sleep");
        command.arg("30");
        let mut child = service::spawn_holding(&lock, &mut command).unwrap();
        // The supervising process is gone; its child still runs.
        drop(lock);
        assert!(service::running(&data).unwrap());
        child.kill().unwrap();
        child.wait().unwrap();
        assert!(!service::running(&data).unwrap());
        std::fs::remove_dir_all(&data).unwrap();
    }

    #[test]
    fn relay_limits_documents_keep_defaults_and_refuse_bad_values() {
        let defaults = RelayLimits::default();
        assert_eq!(parse_limits(br#"{"version":1}"#), Some(defaults));
        assert_eq!(
            parse_limits(
                br#"{"version":1,"max_sessions":64,"max_sessions_per_client":4,
                    "session_bytes_per_second":65536,"total_bytes_per_second":1048576,
                    "idle_timeout_seconds":30}"#
            ),
            Some(RelayLimits {
                max_sessions: 64,
                max_sessions_per_client: 4,
                session_bytes_per_second: 65536,
                total_bytes_per_second: 1_048_576,
                idle_timeout_ms: 30_000,
            })
        );
        for invalid in [
            &br#"{"version":2}"#[..],
            br#"{}"#,
            br#"{"version":1,"max_sessions":0}"#,
            br#"{"version":1,"max_sessions":8,"max_sessions_per_client":9}"#,
            br#"{"version":1,"session_bytes_per_second":9000000,"total_bytes_per_second":8000000}"#,
            br#"{"version":1,"idle_timeout_seconds":9}"#,
            br#"{"version":1,"idle_timeout_seconds":4294968}"#,
            br#"{"version":1,"extra":1}"#,
            b"not json",
        ] {
            assert_eq!(
                parse_limits(invalid),
                None,
                "{}",
                String::from_utf8_lossy(invalid)
            );
        }
    }

    #[test]
    fn relay_commands_take_a_data_folder_and_a_serve_port() {
        let args = |words: &[&str]| words.iter().map(OsString::from).collect::<Vec<_>>();
        let options =
            Options::parse(&args(&["--data", "/tmp/r", "--port", "49737"]), true).unwrap();
        assert_eq!(options.data, Path::new("/tmp/r"));
        assert_eq!(options.port, Some(49737));
        assert!(Options::parse(&args(&["--data", "/tmp/r"]), false).is_ok());
        for invalid in [
            &["--port", "1"][..],
            &["--data", "/tmp/r", "--port", "0"],
            &["--data", "/tmp/r", "--port", "65536"],
            &["--data", "/tmp/r", "--data", "/tmp/s"],
            &["--data"],
            &["--data", "--port"],
            &["--data", "/tmp/r", "extra"],
        ] {
            assert!(Options::parse(&args(invalid), true).is_err(), "{invalid:?}");
        }
        assert!(Options::parse(&args(&["--data", "/tmp/r", "--port", "1"]), false).is_err());
        assert!(command(&args(&["node", "start"]), false).is_none());
    }
}
