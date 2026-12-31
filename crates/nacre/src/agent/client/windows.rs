use std::{
    ffi::{OsStr, OsString},
    fs::{File, OpenOptions},
    io,
    num::NonZeroUsize,
    os::windows::{
        ffi::{OsStrExt, OsStringExt},
        fs::OpenOptionsExt,
        io::AsHandle,
    },
    path::{Path, PathBuf},
    sync::LazyLock,
    time::Instant,
};

use nacre_host::{
    Request,
    windows::{
        files::{Directory, Name, stamp},
        pipe::sidecar_storage_pair,
        process::{InheritedHandle, JobBudget, JobProcess, Launch, SuspendedProcess, job_budget},
    },
};

use super::*;

static JOBS: LazyLock<JobBudget> = LazyLock::new(|| job_budget(u64::MAX));

pub(in crate::local::agent) struct Client {
    system: Directory,
    curl: File,
}

impl Client {
    pub(in crate::local::agent) fn resolve() -> Result<Self> {
        Self::open_system().map_err(|_| Error::Unavailable)
    }

    fn open_system() -> io::Result<Self> {
        let system = open_system_directory(&system_directory()?)?;
        let curl = system.with_native_path(|path| {
            const SHARE_READ: u32 = 1;
            const OPEN_REPARSE_POINT: u32 = 0x0020_0000;
            OpenOptions::new()
                .read(true)
                .share_mode(SHARE_READ)
                .custom_flags(OPEN_REPARSE_POINT)
                .open(path.join("curl.exe"))
        })?;
        let client = Self { system, curl };
        client.verify()?;
        Ok(client)
    }

    fn verify(&self) -> io::Result<()> {
        const REPARSE_POINT: u32 = 0x400;
        use std::os::windows::fs::MetadataExt;

        self.system.revalidate()?;
        let evidence = stamp(self.curl.as_handle())?;
        let named = self
            .system
            .verify_name(&Name::text("curl.exe")?, evidence.identity)?;
        if evidence != named
            || evidence.directory
            || evidence.links == 0
            || evidence.delete_pending
            || self.curl.metadata()?.file_attributes() & REPARSE_POINT != 0
        {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(())
    }

    // Only the child ends of the owner-only pipes and a NUL sink are inherited.
    fn start(&self, arguments: &[&OsStr], bytes: u64) -> Result<(SuspendedProcess, File, File)> {
        let (input_child, input) = sidecar_storage_pair().map_err(launch_error)?;
        let (output, output_child) = sidecar_storage_pair().map_err(launch_error)?;
        let stderr = OpenOptions::new()
            .write(true)
            .open("NUL")
            .map_err(launch_error)?;
        let input_handle =
            InheritedHandle::duplicate(input_child.as_handle()).map_err(launch_error)?;
        let output_handle =
            InheritedHandle::duplicate(output_child.as_handle()).map_err(launch_error)?;
        let error_handle = InheritedHandle::duplicate(stderr.as_handle()).map_err(launch_error)?;

        // Leave headroom for the caller and other work. Process creation
        // rechecks the actual memory and CPU available to the job.
        let measured = nacre_host::available_memory().map_err(|_| Error::Unavailable)? / 4;
        if measured < bytes {
            return Err(Error::Capacity);
        }
        let request = Request {
            fixed_bytes: measured,
            setup_bytes: 0,
            workers: NonZeroUsize::MIN,
            max_buffers: 0,
            bytes_per_buffer: 0,
        };

        self.verify().map_err(|_| Error::Unavailable)?;
        // CreateProcessW refuses the volume-GUID spelling of the application
        // name. The pinned directory and the pinned curl.exe handle, which
        // denies write and delete sharing, keep the drive spelling on the
        // verified image.
        let child = self
            .system
            .with_drive_path(|path| {
                let executable = path.join("curl.exe");
                let mut launch = Launch::new(&executable);
                launch.arguments = arguments;
                launch.directory = Some(path);
                launch.standard = Some([&input_handle, &output_handle, &error_handle]);
                launch.create(&JOBS, &request)
            })
            .map_err(launch_error)?;
        drop((
            input_child,
            output_child,
            input_handle,
            output_handle,
            error_handle,
        ));
        Ok((child, input, output))
    }

    /// One request. The caller keeps its holder lease until this returns,
    /// and `wait` returns only once the child's job is empty or its
    /// termination failed, so the lease outlives the child.
    pub(super) fn exchange(
        &self,
        job: &Job,
        body: &[u8],
        route: &Route<'_>,
        idempotency: &str,
        _holder: &Holder,
        stopped: impl Fn(bool) -> bool,
    ) -> Result<PipeReply> {
        let timeout = Duration::from_secs(job.timeout_seconds);
        let deadline = Instant::now().checked_add(timeout).ok_or(Error::Policy)?;
        let timeout = job.timeout_seconds.to_string();
        let size = MAX_BYTES.to_string();
        let args = curl_args(route.endpoint, &timeout, &size).map(OsStr::new);
        let (child, input, output) = self.start(&args, 2 * body.len() as u64 + MAX_BYTES)?;
        if stopped(true) || Instant::now() >= deadline {
            return Err(Error::Capacity);
        }
        let child = child.resume().map_err(|_| Error::Unavailable)?;
        exchange_pipes(input, output, job, body, route, idempotency, move |ready| {
            wait(child, deadline, || !ready || stopped(false))
        })
    }
}

/// The exit code once curl ends by itself, or `None` when it is stopped at
/// the deadline or by the caller.
fn wait(child: JobProcess, deadline: Instant, stopped: impl Fn() -> bool) -> Result<Option<u32>> {
    let mut unavailable = false;
    while !stopped() {
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        let slice = deadline.min(now + Duration::from_millis(50));
        match child.wait(slice, None) {
            Ok(code) => {
                if child.wait_empty(deadline).is_ok() {
                    return Ok(Some(code));
                }
                unavailable = true;
                break;
            }
            Err(error) if error.kind() == io::ErrorKind::TimedOut => {}
            Err(_) => {
                unavailable = true;
                break;
            }
        }
    }
    child
        .terminate_and_wait(1, Instant::now() + Duration::from_secs(5))
        .map_err(|_| Error::Unavailable)?;
    if unavailable {
        Err(Error::Unavailable)
    } else {
        Ok(None)
    }
}

fn launch_error(error: io::Error) -> Error {
    match error.kind() {
        io::ErrorKind::WouldBlock | io::ErrorKind::ResourceBusy | io::ErrorKind::OutOfMemory => {
            Error::Capacity
        }
        _ => Error::Unavailable,
    }
}

#[allow(unsafe_code)]
fn open_system_directory(path: &Path) -> io::Result<Directory> {
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn CompareStringOrdinal(
            left: *const u16,
            left_len: i32,
            right: *const u16,
            right_len: i32,
            ignore_case: i32,
        ) -> i32;
    }

    // The OS supplies a DOS spelling. Directory requires the stored spelling
    // of every component. Accept case differences and pin the same path.
    let canonical = path.canonicalize()?;
    let original: Vec<_> = path.as_os_str().encode_wide().collect();
    let stored: Vec<_> = canonical.as_os_str().encode_wide().collect();
    const VERBATIM: [u16; 4] = [92, 92, 63, 92];
    let original = original.strip_prefix(&VERBATIM).unwrap_or(&original);
    let stored = stored.strip_prefix(&VERBATIM).unwrap_or(&stored);
    let len = |words: &[u16]| i32::try_from(words.len()).map_err(|_| io::ErrorKind::InvalidInput);
    let original_len = len(original)?;
    let stored_len = len(stored)?;
    // SAFETY: Both UTF-16 buffers are live and their exact lengths are passed.
    match unsafe {
        CompareStringOrdinal(
            original.as_ptr(),
            original_len,
            stored.as_ptr(),
            stored_len,
            1,
        )
    } {
        0 => Err(io::Error::last_os_error()),
        2 => Directory::open(&canonical),
        _ => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "system directory changed",
        )),
    }
}

#[allow(unsafe_code)]
fn system_directory() -> io::Result<PathBuf> {
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetSystemDirectoryW(path: *mut u16, length: u32) -> u32;
    }

    let mut probe = [0];
    // SAFETY: The probe is writable for one UTF-16 unit. The system path is
    // absolute, so the return value gives the required capacity.
    let capacity = unsafe { GetSystemDirectoryW(probe.as_mut_ptr(), 1) };
    if capacity == 0 {
        return Err(io::Error::last_os_error());
    }
    let mut buffer = Vec::new();
    buffer
        .try_reserve_exact(capacity as usize)
        .map_err(|_| io::ErrorKind::OutOfMemory)?;
    buffer.resize(capacity as usize, 0);
    // SAFETY: The buffer is writable for exactly the requested capacity.
    let length = unsafe { GetSystemDirectoryW(buffer.as_mut_ptr(), capacity) };
    if length == 0 {
        return Err(io::Error::last_os_error());
    }
    if length >= capacity {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let path = PathBuf::from(OsString::from_wide(&buffer[..length as usize]));
    if !path.is_absolute() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(path)
}

#[cfg(test)]
pub(super) mod tests {
    use std::{io::BufRead, path::Path};

    use super::*;
    use crate::local::agent::tests::put;

    #[test]
    fn win_system_directory_uses_stored_case() {
        let tree = crate::local::agent::tests::TestTree::new();
        let root = tree.root();
        let stored = root.private_child("MixedCase", true).unwrap();
        let supplied = tree.0.join("mixedcase");
        let refused = Directory::open(&supplied).err().unwrap();
        assert_eq!(refused.kind(), io::ErrorKind::PermissionDenied);
        let system = open_system_directory(&supplied).unwrap();
        assert_eq!(system.identity(), stored.directory().identity());
    }

    pub(in crate::local::agent::client) fn check_native(
        path: &Path,
        job: &Job,
        body: &[u8],
        route: &Route<'_>,
    ) {
        let profile = Root::open_native(path).unwrap();
        let data = profile.private_child("data", true).unwrap();
        let keys = profile.private_child("keys", true).unwrap();
        put(&keys, "model-key", b"private-key\r\n");
        let inside = data.private_child("keys", true).unwrap();
        put(&inside, "model-key", b"private-key\n");
        let key_path = path.join("keys").join("model-key");
        assert_eq!(
            Credential::load(&key_path, &[&data]).unwrap().0,
            "private-key"
        );
        // A key inside an approved root is refused, as is a missing one.
        assert!(matches!(
            Credential::load(&path.join("data").join("keys").join("model-key"), &[&data]),
            Err(Error::Credential)
        ));
        assert!(matches!(
            Credential::load(&path.join("keys").join("missing"), &[&data]),
            Err(Error::Credential)
        ));

        let alias = key_path.with_file_name("key-alias");
        std::fs::hard_link(&key_path, &alias).unwrap();
        assert!(matches!(
            Credential::load(&key_path, &[&data]),
            Err(Error::Credential)
        ));
        std::fs::remove_file(alias).unwrap();

        let client = Client::open_system().expect("open and verify Windows system curl.exe");
        let (version, mut input, stdout) = client
            .start(&[OsStr::new("--disable"), OsStr::new("--version")], 1)
            .expect("start verified system cURL in a Windows job");
        input.flush().unwrap();
        drop(input);
        let version = version.resume().unwrap();
        assert_eq!(
            wait(version, Instant::now() + Duration::from_secs(10), || false),
            Ok(Some(0))
        );
        let (version, status) = read_response(stdout);
        assert_eq!(status, Ok(()));
        assert!(version.starts_with(b"curl "));
        eprintln!(
            "{}",
            String::from_utf8_lossy(&version).lines().next().unwrap()
        );

        // A missing host gives exit code 3 after curl parses the config
        // and consumes the body. The transfer never opens a connection.
        let args = [
            "--disable",
            "--silent",
            "--url",
            "https://",
            "--config",
            "-",
        ]
        .map(OsStr::new);
        let (probe, mut input, stdout) = client
            .start(&args, 2 * body.len() as u64 + MAX_BYTES)
            .expect("start offline request parser probe");
        let probe = probe.resume().unwrap();
        thread::scope(|scope| {
            let writer = scope.spawn(move || {
                write_config(&mut input, job, body, route, "offline-test").unwrap();
            });
            let reader = scope.spawn(|| read_response(stdout));
            let deadline = Instant::now() + Duration::from_secs(10);
            let exit = probe.wait(deadline, None);
            if exit.is_err() {
                probe
                    .terminate_and_wait(1, Instant::now() + Duration::from_secs(5))
                    .unwrap();
            }
            assert_eq!(exit.unwrap(), 3);
            probe.wait_empty(deadline).unwrap();
            writer.join().unwrap();
            assert_eq!(reader.join().unwrap(), (Vec::new(), Ok(())));
        });

        let args = ["--disable", "--silent", "--config", "-"].map(OsStr::new);
        let (blocked, mut input, output) = client.start(&args, 1).unwrap();
        let blocked = blocked.resume().unwrap();
        let process = blocked.identity();
        input.write_all(b"silent\n").unwrap();
        let timeout = blocked.wait(Instant::now() + Duration::from_millis(100), None);
        assert!(matches!(timeout, Err(error) if error.kind() == io::ErrorKind::TimedOut));
        assert_eq!(
            wait(blocked, Instant::now() + Duration::from_secs(10), || true),
            Ok(None)
        );
        assert!(nacre_host::windows::process::process_has_exited(process).unwrap());
        drop(input);
        assert_eq!(read_response(output), (Vec::new(), Ok(())));

        let (peer_input, input) = sidecar_storage_pair().unwrap();
        let (output, mut peer_output) = sidecar_storage_pair().unwrap();
        let packet = format!(
            r#"{{"id":"pipe-reply","model":"{}","choices":[{{"index":0,"message":{{"content":"synthetic output"}},"finish_reason":"stop"}}]}}"#,
            job.chat.model,
        );
        let raw = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{packet}");
        thread::scope(|scope| {
            let peer = scope.spawn(move || {
                let mut reader = std::io::BufReader::new(peer_input);
                let mut headers = String::new();
                // Authorization, Idempotency-Key, Content-Type, Accept, the
                // configured headers, Expect and the body flag.
                for _ in 0..6 + route.headers.len() {
                    assert_ne!(reader.read_line(&mut headers).unwrap(), 0);
                }
                assert!(headers.contains("Authorization: Bearer synthetic-key"));
                assert!(headers.ends_with("data-binary = \"@-\"\n"));
                let mut bytes = vec![0; body.len()];
                reader.read_exact(&mut bytes).unwrap();
                assert_eq!(bytes, body);
                peer_output.write_all(raw.as_bytes()).unwrap();
            });
            let reply = exchange_pipes(input, output, job, body, route, "request-id", |ready| {
                peer.join().unwrap();
                Ok(ready.then_some(0))
            })
            .unwrap();
            assert!(reply.complete);
            let delivery = check_response(
                &reply.bytes,
                job,
                route.key,
                SystemTime::UNIX_EPOCH,
                reply.complete,
            );
            assert!(
                matches!(delivery.outcome, Outcome::Completed { ref id, .. } if id == "pipe-reply")
            );
        });
    }
}
