#![cfg(windows)]

use std::{
    cell::Cell,
    fs,
    io::{self, BufRead, BufReader, Read, Write},
    os::windows::io::{AsRawHandle, BorrowedHandle, FromRawHandle, OwnedHandle},
    path::PathBuf,
    pin::Pin,
    process::{Child, Command, Stdio},
    ptr::{null, null_mut},
    sync::mpsc,
    task::{Context, Poll, Waker},
    thread,
    time::{Duration, Instant},
};

use nacre_host::Budget;
use nacre_host::windows::{
    capacity::{available_memory, current_process_usage, memory_headroom},
    commit::Stage,
    files::{Directory, Name, ReaderShare},
    lease::Lease,
    pipe::{
        Address, ApiAdmission, ApiListener, AuthenticatedApi, RENDEZVOUS_FILE, SidecarListener,
        SyncPipe, connect_api, connect_sidecar,
    },
    process::{Cancellation, ProcessIdentity},
    security::with_owner_security,
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use windows_sys::Win32::{
    Foundation::{
        ERROR_ACCESS_DENIED, ERROR_BROKEN_PIPE, ERROR_NO_DATA, ERROR_NO_TOKEN, ERROR_PIPE_BUSY,
        ERROR_PIPE_NOT_CONNECTED, INVALID_HANDLE_VALUE, LocalFree,
    },
    Security::{
        Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW, SECURITY_ATTRIBUTES,
        TOKEN_QUERY,
    },
    Storage::FileSystem::{
        CreateFileW, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, FILE_GENERIC_READ,
        FILE_GENERIC_WRITE, FILE_WRITE_DATA, OPEN_EXISTING, PIPE_ACCESS_DUPLEX, SECURITY_ANONYMOUS,
        SECURITY_IDENTIFICATION, SECURITY_SQOS_PRESENT, WriteFile,
    },
    System::{
        Pipes::{
            CreateNamedPipeW, GetNamedPipeInfo, PIPE_REJECT_REMOTE_CLIENTS,
            PIPE_UNLIMITED_INSTANCES, PeekNamedPipe,
        },
        Threading::{GetCurrentProcess, GetCurrentThread, OpenThreadToken},
    },
};

const WATCHDOG: Duration = Duration::from_secs(30);
const HANDLE_COUNT_CHILD: &str = "NACRE_PIPE_HANDLE_COUNT_CHILD";

/// Run a test that counts the whole process's handles alone in a child copy
/// of this binary. Libtest runs the binary's other tests on other threads of
/// one process, and their pipes, events and threads move the count both
/// ways. Returns true in the child, which then runs the test body.
fn alone_in_child(test: &str) -> bool {
    if std::env::var_os(HANDLE_COUNT_CHILD).is_some() {
        return true;
    }
    let output = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", test, "--nocapture", "--test-threads=1"])
        .env(HANDLE_COUNT_CHILD, "1")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    let (stdout, stderr) = (
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    println!("{stdout}");
    eprintln!("{stderr}");
    assert!(
        output.status.success(),
        "{test} in its own process: {}",
        output.status
    );
    // A filter that matched nothing would also exit successfully.
    assert!(
        stdout.contains("1 passed"),
        "{test} did not run in its own process"
    );
    false
}

fn deadline() -> Instant {
    Instant::now() + WATCHDOG
}

fn name(text: &str) -> Name {
    Name::text(text).unwrap()
}

fn tag() -> String {
    let mut random = [0; 8];
    getrandom::fill(&mut random).unwrap();
    format!("pipe-{:016x}", u64::from_le_bytes(random))
}

struct Fixture(PathBuf);

impl Fixture {
    fn new() -> (Self, Directory) {
        let base = PathBuf::from(
            std::env::var_os("NACRE_TEST_FILE_ROOT")
                .expect("set NACRE_TEST_FILE_ROOT to the checked local NTFS fixture root"),
        );
        let parent = Directory::open(&base).unwrap();
        let label = tag();
        let root = parent.create_private_child(&name(&label)).unwrap();
        (Self(base.join(label)), root)
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

#[allow(unsafe_code)]
fn current_identity() -> ProcessIdentity {
    // SAFETY: the process pseudo-handle is always valid.
    ProcessIdentity::read(unsafe { BorrowedHandle::borrow_raw(GetCurrentProcess()) }).unwrap()
}

fn code<T>(result: io::Result<T>) -> i32 {
    result
        .err()
        .expect("expected a Win32 failure")
        .raw_os_error()
        .unwrap()
}

fn kind<T>(result: io::Result<T>) -> io::ErrorKind {
    result.err().expect("expected an I/O failure").kind()
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

fn raw_create(
    address: &str,
    first: bool,
    max_instances: u32,
    mode: u32,
) -> io::Result<OwnedHandle> {
    create_fixture_pipe(address, first, max_instances, mode, None)
}

#[allow(unsafe_code)]
fn create_fixture_pipe(
    address: &str,
    first: bool,
    max_instances: u32,
    mode: u32,
    security: Option<&SECURITY_ATTRIBUTES>,
) -> io::Result<OwnedHandle> {
    let address = wide(address);
    let access = PIPE_ACCESS_DUPLEX
        | FILE_FLAG_OVERLAPPED
        | if first {
            FILE_FLAG_FIRST_PIPE_INSTANCE
        } else {
            0
        };
    // SAFETY: terminated address and valid parameters. Fixtures with a default
    // descriptor carry no request data.
    let handle = unsafe {
        CreateNamedPipeW(
            address.as_ptr(),
            access,
            mode,
            max_instances,
            0,
            0,
            0,
            security.map_or(null(), std::ptr::from_ref),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the successful call transferred a distinct handle.
    Ok(unsafe { OwnedHandle::from_raw_handle(handle) })
}

#[allow(unsafe_code)]
fn raw_open(address: &str, qos: u32) -> io::Result<OwnedHandle> {
    let address = wide(address);
    // SAFETY: terminated address, noninheritable synchronous fixture client.
    let handle = unsafe {
        CreateFileW(
            address.as_ptr(),
            FILE_GENERIC_READ | FILE_WRITE_DATA,
            0,
            null(),
            OPEN_EXISTING,
            SECURITY_SQOS_PRESENT | qos,
            null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the successful call transferred a distinct handle.
    Ok(unsafe { OwnedHandle::from_raw_handle(handle) })
}

#[allow(unsafe_code)]
fn raw_write(handle: &OwnedHandle, bytes: &[u8]) {
    let mut count = 0;
    let size = u32::try_from(bytes.len()).unwrap();
    // SAFETY: this fixture handle is synchronous and the input/count are live.
    let ok = unsafe {
        WriteFile(
            handle.as_raw_handle(),
            bytes.as_ptr(),
            size,
            &mut count,
            null_mut(),
        )
    };
    assert_ne!(ok, 0, "{}", io::Error::last_os_error());
    assert_eq!(count, size);
}

#[allow(unsafe_code)]
fn pipe_info(handle: &OwnedHandle) -> u32 {
    let mut instances = 0;
    // SAFETY: The handle is borrowed and instances is writable.
    assert_ne!(
        unsafe {
            GetNamedPipeInfo(
                handle.as_raw_handle(),
                null_mut(),
                null_mut(),
                null_mut(),
                &mut instances,
            )
        },
        0,
        "{}",
        io::Error::last_os_error()
    );
    instances
}

#[allow(unsafe_code)]
fn assert_process_thread() {
    let mut token = null_mut();
    // SAFETY: This queries the current thread without changing its token.
    let result = unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut token) };
    let error = io::Error::last_os_error();
    if result != 0 {
        // SAFETY: OpenThreadToken returned an owned token handle.
        drop(unsafe { OwnedHandle::from_raw_handle(token) });
    }
    assert_eq!(result, 0, "impersonation survived authentication");
    assert_eq!(error.raw_os_error(), Some(ERROR_NO_TOKEN as i32));
}

#[test]
fn win_pipe_first_instance_name_and_instance_width() {
    let listener = ApiListener::bind().unwrap();
    let address = listener.address().to_string();
    assert_eq!(
        code(raw_create(
            &address,
            true,
            PIPE_UNLIMITED_INSTANCES,
            PIPE_REJECT_REMOTE_CLIENTS
        )),
        ERROR_ACCESS_DENIED as i32,
    );
    let client = raw_open(&address, SECURITY_IDENTIFICATION).unwrap();
    let observed = pipe_info(&client);
    println!("API maxInstances field: expected sentinel 255, observed {observed}");
    assert_eq!(observed, 255);

    // The full-name boundary is exercised by win_pipe_name_and_transfer_validators.
    for (instances, pass) in [
        (0, false),
        (1, true),
        (2, true),
        (254, true),
        (255, true),
        (256, false),
    ] {
        let address = format!(r"\\.\pipe\{}", tag());
        let actual = raw_create(&address, true, instances, PIPE_REJECT_REMOTE_CLIENTS);
        println!(
            "CreateNamedPipeW maxInstances {instances} instances: expected create={pass}, observed {:?}",
            actual.as_ref().map(|_| ()).map_err(io::Error::raw_os_error)
        );
        assert_eq!(actual.is_ok(), pass);
    }

    let listener = SidecarListener::bind().unwrap();
    let address = listener.address().to_string();
    let nonce = address.rsplit_once('-').unwrap().1;
    for digits in [31, 32, 33] {
        let stem = address.strip_suffix(nonce).unwrap();
        let candidate = format!("{stem}{}", "a".repeat(digits));
        let result = Address::parse_sidecar(&candidate);
        println!(
            "sidecar nonce {digits} hexadecimal digits: expected {}, observed {:?}",
            digits == 32,
            result.as_ref().map(|_| ()).map_err(io::Error::kind)
        );
        assert_eq!(result.is_ok(), digits == 32);
    }
    assert_eq!(
        Address::parse_sidecar(&address).unwrap(),
        listener.address()
    );
    for invalid in [
        address.replace("nacre-p2p-", "nacre-api-"),
        address.replace(r"\\.\", r"\\remote\"),
    ] {
        assert_eq!(
            kind(Address::parse_sidecar(&invalid)),
            io::ErrorKind::InvalidInput
        );
    }
}

fn read_record(root: &Directory) -> Vec<u8> {
    let file = root
        .open_read(&name(RENDEZVOUS_FILE), ReaderShare::Pinned)
        .unwrap();
    let mut bytes = vec![0; file.stamp().unwrap().length as usize];
    file.io().read_exact_at(0, &mut bytes).unwrap();
    bytes
}

fn write_record(root: &Directory, lease: &Lease, bytes: &[u8]) {
    let filename = name(RENDEZVOUS_FILE);
    let mut stage = Stage::create(root).unwrap();
    stage.write_at(0, bytes).unwrap();
    match root.probe(&filename).unwrap() {
        Some(file) => stage.replace(root, &filename, file.identity, lease, &mut |_| Ok(())),
        None => stage.publish_new(root, &filename, &mut |_| Ok(())),
    }
    .unwrap();
}

#[allow(unsafe_code)]
fn no_client_bytes(pipe: &OwnedHandle) {
    let mut available = 0;
    // SAFETY: the data buffer is omitted and available is writable.
    let result = unsafe {
        PeekNamedPipe(
            pipe.as_raw_handle(),
            null_mut(),
            0,
            null_mut(),
            &mut available,
            null_mut(),
        )
    };
    if result == 0 {
        let error = io::Error::last_os_error().raw_os_error().unwrap() as u32;
        assert!(
            [ERROR_BROKEN_PIPE, ERROR_NO_DATA, ERROR_PIPE_NOT_CONNECTED].contains(&error),
            "unexpected pipe state {error}"
        );
    }
    assert_eq!(
        available, 0,
        "an unverified endpoint received request bytes"
    );
}

#[allow(unsafe_code)]
fn permissive_fixture_pipe(address: &str) -> OwnedHandle {
    // Directory::open has initialized TokenOwner to the test process's user.
    // Supply the broad DACL directly so the test is independent of the logon's
    // default ACL and can open a client handle far enough to inspect it.
    let sddl = wide("D:P(A;;GRGW;;;WD)(A;;GRGW;;;SY)");
    let mut descriptor = null_mut();
    // SAFETY: SDDL is terminated and the output pointer is writable.
    let converted = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            1,
            &mut descriptor,
            null_mut(),
        )
    };
    assert_ne!(converted, 0, "{}", io::Error::last_os_error());
    let security = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor,
        bInheritHandle: 0,
    };
    let result = create_fixture_pipe(
        address,
        true,
        PIPE_UNLIMITED_INSTANCES,
        PIPE_REJECT_REMOTE_CLIENTS,
        Some(&security),
    );
    // SAFETY: The synchronous call finished copying the allocated descriptor.
    unsafe { LocalFree(descriptor) };
    result.unwrap()
}

#[test]
fn win_api_rendezvous_wrong_root_fake_and_recycled_pid() {
    let (_fixture, root) = Fixture::new();
    let (_other_fixture, other) = Fixture::new();
    let lease = Lease::acquire_writer(&root).unwrap();
    let other_lease = Lease::acquire_writer(&other).unwrap();
    let mut listener = ApiListener::bind().unwrap();
    listener.publish(&root, &lease).unwrap();
    let record = read_record(&root);

    write_record(&other, &other_lease, &record);
    let wrong = connect_api(&other).err().unwrap();
    assert_eq!(
        wrong.to_string(),
        "API rendezvous belongs to a different root"
    );

    for length in [record.len() - 1, record.len(), record.len() + 1] {
        let mut bytes = record.clone();
        bytes.resize(length, 0);
        write_record(&root, &lease, &bytes);
        let result = connect_api(&root);
        println!(
            "rendezvous length {length} bytes: expected {}, observed {:?}",
            length == record.len(),
            result.as_ref().map(|_| ()).map_err(io::Error::kind)
        );
        if length == record.len() {
            let client = result.unwrap();
            let server = listener.accept_with_credit((), deadline(), None).unwrap();
            drop((client, server));
        } else {
            assert_eq!(kind(result), io::ErrorKind::InvalidData);
        }
    }

    let mut fake = record.clone();
    fake[0] ^= 0x80;
    write_record(&root, &lease, &fake);
    assert_eq!(kind(connect_api(&root)), io::ErrorKind::InvalidData);

    let identity = current_identity();
    for created in [identity.created - 1, identity.created, identity.created + 1] {
        let mut generation = record.clone();
        generation[52..60].copy_from_slice(&created.to_le_bytes());
        write_record(&root, &lease, &generation);
        if created == identity.created {
            let client = connect_api(&root);
            println!(
                "creation time {created} FILETIME units: expected connect, observed {:?}",
                client.as_ref().map(|_| ())
            );
            let client = client.unwrap();
            let server = listener.accept_with_credit((), deadline(), None).unwrap();
            drop((client, server));
        } else {
            let error = connect_api(&root).err().unwrap();
            println!(
                "creation time {created} FILETIME units: expected generation denial, observed {error}"
            );
            assert_eq!(error.to_string(), "pipe peer process generation changed");
            // Refusal disconnects before sending. Recycle the now-dead client
            // and preserve the original listener's ownership of the name.
            assert!(listener.accept_with_credit((), deadline(), None).is_err());
        }
    }

    let address = listener.address().to_string();
    drop(listener);
    let decoy = permissive_fixture_pipe(&address);
    write_record(&root, &lease, &record);
    let error = connect_api(&root).err().unwrap();
    println!("correct owner and process with a permissive DACL: expected denial, observed {error}");
    assert_eq!(error.to_string(), "unexpected pipe DACL");
    no_client_bytes(&decoy);
}

#[test]
fn win_api_actual_read_token_and_tokio_handoff() {
    let (_fixture, root) = Fixture::new();
    let lease = Lease::acquire_writer(&root).unwrap();
    let mut listener = ApiListener::bind().unwrap();
    listener.publish(&root, &lease).unwrap();

    let anonymous = raw_open(&listener.address().to_string(), SECURITY_ANONYMOUS).unwrap();
    let pending = listener.accept_with_credit((), deadline(), None).unwrap();
    raw_write(&anonymous, b"x");
    assert!(pending.authenticate(deadline(), None).is_err());
    assert_process_thread();
    drop(anonymous);

    let client = connect_api(&root).unwrap();
    let pending = listener.accept_with_credit((), deadline(), None).unwrap();
    // Register the client and prime the server before its registration.
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .build()
        .unwrap();
    runtime.block_on(async {
        let mut client = client.into_tokio().unwrap();
        let request = b"GET /health HTTP/1.1\r\n\r\n";
        let mut sent = 0;
        while sent < request.len() {
            let count = std::future::poll_fn(|cx| {
                std::pin::Pin::new(&mut client).poll_write(cx, &request[sent..])
            })
            .await
            .unwrap();
            assert!(count > 0);
            sent += count;
        }
        let authenticated = pending.authenticate(deadline(), None).unwrap();
        assert_process_thread();
        let mut server = authenticated.into_tokio().unwrap();
        assert_eq!(server.peer().identity(), current_identity());
        let mut contents = [0; 64];
        let mut received = ReadBuf::new(&mut contents);
        while received.filled().len() < request.len() {
            let previous = received.filled().len();
            std::future::poll_fn(|cx| std::pin::Pin::new(&mut server).poll_read(cx, &mut received))
                .await
                .unwrap();
            assert!(received.filled().len() > previous);
        }
        assert_eq!(received.filled(), request);
        assert_process_thread();
    });
}

#[test]
fn win_sidecar_byte_stream_split_coalesced_disconnect_and_retry() {
    let listener = SidecarListener::bind().unwrap();
    let client = connect_sidecar(listener.address(), current_identity()).unwrap();
    assert_eq!(
        code(connect_sidecar(listener.address(), current_identity())),
        ERROR_PIPE_BUSY as i32,
    );
    let server = listener
        .accept(current_identity(), deadline(), None)
        .unwrap();
    assert_eq!(server.pending_bytes().unwrap(), 0);
    let mut writer = client.writer(deadline(), None);
    writer.write_all(&[0, 0]).unwrap();
    assert_eq!(server.pending_bytes().unwrap(), 2);
    let mut reader = server.reader(deadline(), None);
    let mut header = [0; 4];
    assert_eq!(reader.read(&mut header).unwrap(), 2);
    writer
        .write_all(&[0, 3, 1, 2, 3, 0, 0, 0, 1, 4, 0, 0, 0, 2, 5])
        .unwrap();
    reader.read_exact(&mut header[2..]).unwrap();
    let mut body = [0; 3];
    assert_eq!(u32::from_be_bytes(header), 3);
    reader.read_exact(&mut body).unwrap();
    assert_eq!(body, [1, 2, 3]);
    reader.read_exact(&mut header).unwrap();
    assert_eq!(u32::from_be_bytes(header), 1);
    reader.read_exact(&mut body[..1]).unwrap();
    assert_eq!(body[0], 4);
    reader.read_exact(&mut header).unwrap();
    assert_eq!(u32::from_be_bytes(header), 2);
    drop(writer);
    drop(client);
    assert_eq!(
        reader.read_exact(&mut body[..2]).unwrap_err().kind(),
        io::ErrorKind::UnexpectedEof
    );

    drop(reader);
    drop(server);
    let replacement = SidecarListener::bind().unwrap();
    assert!(connect_sidecar(replacement.address(), current_identity()).is_ok());
}

struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn win_pipe_crashed_server_stale_record_and_rebind() {
    const CHILD: &str = "NACRE_PIPE_CRASH_CHILD";
    if let Some(path) = std::env::var_os(CHILD) {
        let root = Directory::open_private(&PathBuf::from(path)).unwrap();
        let lease = Lease::acquire_writer(&root).unwrap();
        let listener = ApiListener::bind().unwrap();
        listener.publish(&root, &lease).unwrap();
        println!("\nPIPE READY {}", listener.address());
        io::stdout().flush().unwrap();
        let peer = listener.address();
        loop {
            thread::park();
            std::hint::black_box(&peer);
        }
    }

    let (fixture, root) = Fixture::new();
    let child = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "win_pipe_crashed_server_stale_record_and_rebind",
            "--nocapture",
        ])
        .env(CHILD, &fixture.0)
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut child = ChildGuard(child);
    let stdout = child.0.stdout.take().unwrap();
    let (send, receive) = mpsc::channel();
    let output = thread::spawn(move || {
        for line in BufReader::new(stdout).lines().map_while(Result::ok) {
            if let Some(address) = line.strip_prefix("PIPE READY ") {
                send.send(address.to_owned()).unwrap();
                break;
            }
        }
    });
    let old_name = receive.recv_timeout(WATCHDOG).unwrap();
    let client = connect_api(&root).unwrap().into_sync();
    let live_identity = client.peer().identity();
    assert_eq!(live_identity.pid, child.0.id());
    child.0.kill().unwrap();
    assert!(!child.0.wait().unwrap().success());
    output.join().unwrap();
    assert_eq!(
        client.peer().check_live().unwrap_err().to_string(),
        "pipe peer process exited"
    );
    assert!(connect_api(&root).is_err());
    drop(client);
    drop(
        raw_create(
            &old_name,
            true,
            PIPE_UNLIMITED_INSTANCES,
            PIPE_REJECT_REMOTE_CLIENTS,
        )
        .unwrap(),
    );

    let lease = Lease::acquire_writer(&root).unwrap();
    let mut listener = ApiListener::bind().unwrap();
    assert_ne!(listener.address().to_string(), old_name);
    listener.publish(&root, &lease).unwrap();
    let client = connect_api(&root).unwrap().into_sync();
    assert_ne!(client.peer().identity(), live_identity);
    let pending = listener.accept_with_credit((), deadline(), None).unwrap();
    client.writer(deadline(), None).write_all(b"r").unwrap();
    assert!(pending.authenticate(deadline(), None).is_ok());
}

fn establish<C>(
    root: &Directory,
    listener: &mut ApiListener,
    credit: C,
) -> (SyncPipe, AuthenticatedApi<C>) {
    let client = connect_api(root).unwrap().into_sync();
    let pending = listener
        .accept_with_credit(credit, deadline(), None)
        .unwrap();
    client.writer(deadline(), None).write_all(b"x").unwrap();
    (client, pending.authenticate(deadline(), None).unwrap())
}

// Exercise the caller-owned credits carried by a connection. Measure the
// native cost with both endpoints alive before selecting the test supply.
struct HandleCredit<'a> {
    remaining: &'a Cell<u32>,
    cost: u32,
}

impl<'a> HandleCredit<'a> {
    fn reserve(remaining: &'a Cell<u32>, cost: u32) -> Option<Self> {
        remaining.set(remaining.get().checked_sub(cost)?);
        Some(Self { remaining, cost })
    }
}

impl Drop for HandleCredit<'_> {
    fn drop(&mut self) {
        self.remaining.set(self.remaining.get() + self.cost);
    }
}

#[test]
fn win_api_capacity_and_simultaneous_connections() {
    if !alone_in_child("win_api_capacity_and_simultaneous_connections") {
        return;
    }
    let (_fixture, root) = Fixture::new();
    let lease = Lease::acquire_writer(&root).unwrap();
    let mut listener = ApiListener::bind().unwrap();
    listener.publish(&root, &lease).unwrap();
    let baseline = current_process_usage().unwrap().handles;

    let sample = establish(&root, &mut listener, ());
    let sample_usage = current_process_usage().unwrap().handles;
    let handles_per_pair = sample_usage.checked_sub(baseline).unwrap();
    assert!(handles_per_pair > 1);
    drop(sample);
    assert_eq!(current_process_usage().unwrap().handles, baseline);

    for count in [254, 255, 256] {
        let memory = available_memory().unwrap();
        let demand = count * handles_per_pair;
        for supply in [demand - 1, demand, demand + 1] {
            let remaining = Cell::new(supply);
            let mut connections = Vec::new();
            for _ in 0..count {
                let Some(credit) = HandleCredit::reserve(&remaining, handles_per_pair) else {
                    break;
                };
                connections.push(establish(&root, &mut listener, credit));
            }
            let expected = if supply < demand { count - 1 } else { count };
            let actual = current_process_usage().unwrap().handles - baseline;
            println!(
                "demand {demand} handles for {count} requests, supply {supply} handles, host headroom {memory} bytes: expected {expected} admitted, observed {} admitted and {actual} live handles",
                connections.len()
            );
            assert_eq!(connections.len(), expected as usize);
            assert_eq!(actual, expected * handles_per_pair);
            let supply = if supply < demand {
                remaining.set(remaining.get() + 1);
                let credit = HandleCredit::reserve(&remaining, handles_per_pair).unwrap();
                connections.push(establish(&root, &mut listener, credit));
                let recovered = current_process_usage().unwrap().handles - baseline;
                println!(
                    "retry at {demand} available handles: expected {count} admitted, observed {} and {recovered} live handles",
                    connections.len()
                );
                assert_eq!(recovered, demand);
                demand
            } else {
                supply
            };
            drop(connections);
            assert_eq!(remaining.get(), supply);
            assert_eq!(current_process_usage().unwrap().handles, baseline);
        }

        let transport = listener.demand();
        let handles = count * transport.handles;
        let bytes = u64::from(count) * transport.bytes;
        let budget = transport_budget(bytes);
        let admission = ApiAdmission::new(&budget, handles, 0);
        let mut connections = Vec::new();
        for _ in 0..count {
            let client = connect_api(&root).unwrap().into_sync();
            let pending = listener.accept(&admission, deadline(), None).unwrap();
            client.writer(deadline(), None).write_all(b"x").unwrap();
            connections.push((client, pending.authenticate(deadline(), None).unwrap()));
        }
        let peak = current_process_usage().unwrap();
        println!(
            "{count} measured slots, reserved handles={handles} and bytes={bytes}, retained native handles={} private commit={}",
            peak.handles - baseline,
            peak.private_commit_bytes
        );
        assert_eq!(peak.handles - baseline, count * handles_per_pair);
        assert_eq!(admission.remaining_handles(), 0);
        assert_eq!(
            kind(listener.accept(&admission, deadline(), None)),
            io::ErrorKind::ResourceBusy,
        );
        drop(connections.pop().unwrap());
        let client = connect_api(&root).unwrap().into_sync();
        let pending = listener.accept(&admission, deadline(), None).unwrap();
        client.writer(deadline(), None).write_all(b"r").unwrap();
        connections.push((client, pending.authenticate(deadline(), None).unwrap()));
        assert_eq!(admission.remaining_handles(), 0);
        drop(connections);
        assert_eq!(admission.remaining_handles(), handles);
        assert_eq!(current_process_usage().unwrap().handles, baseline);
    }

    let barrier = std::sync::Barrier::new(3);
    thread::scope(|scope| {
        let (send, receive) = mpsc::channel();
        for byte in *b"ab" {
            let send = send.clone();
            let barrier = &barrier;
            let root = &root;
            scope.spawn(move || {
                barrier.wait();
                let end = deadline();
                let client = loop {
                    match connect_api(root) {
                        Ok(client) => break client.into_sync(),
                        Err(error) if error.raw_os_error() == Some(ERROR_PIPE_BUSY as i32) => {
                            assert!(Instant::now() < end, "listener did not rotate");
                            thread::yield_now();
                        }
                        Err(error) => panic!("connect: {error}"),
                    }
                };
                client.writer(end, None).write_all(&[byte]).unwrap();
                send.send(client).unwrap();
            });
        }
        barrier.wait();
        let end = deadline();
        let first = listener.accept_with_credit((), end, None).unwrap();
        let second = listener.accept_with_credit((), end, None).unwrap();
        let clients = [
            receive.recv_timeout(WATCHDOG).unwrap(),
            receive.recv_timeout(WATCHDOG).unwrap(),
        ];
        for pending in [first, second] {
            assert!(pending.authenticate(end, None).is_ok());
        }
        drop(clients);
    });
}

fn transport_budget(limit: u64) -> Budget {
    Budget::new_with_memory(move || Ok((memory_headroom()?, std::num::NonZeroUsize::MIN, limit)))
}

#[test]
fn win_api_measured_admission_and_async_retirement() {
    if !alone_in_child("win_api_measured_admission_and_async_retirement") {
        return;
    }
    let (_fixture, root) = Fixture::new();
    let lease = Lease::acquire_writer(&root).unwrap();
    let mut listener = ApiListener::bind().unwrap();
    listener.publish(&root, &lease).unwrap();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .build()
        .unwrap();
    let (client, authenticated) = establish(&root, &mut listener, ());
    // Warm the Windows completion pool before taking the handle baseline.
    runtime.block_on(async {
        let mut server = authenticated.into_tokio().unwrap();
        std::future::poll_fn(|cx| Pin::new(&mut server).poll_write(cx, b"w"))
            .await
            .unwrap();
        let mut byte = [0];
        client
            .reader(deadline(), None)
            .read_exact(&mut byte)
            .unwrap();
        assert_eq!(byte, *b"w");
        std::future::poll_fn(|cx| Pin::new(&mut server).poll_shutdown(cx))
            .await
            .unwrap();
    });
    drop(client);
    let baseline = current_process_usage().unwrap().handles;
    let demand = listener.demand();
    let headroom = available_memory().unwrap();
    assert!(headroom > demand.bytes);
    println!(
        "transport demand {demand:?}, measured memory headroom {headroom}, warm handles {baseline}"
    );

    for (handles, bytes, expected) in [
        (0, demand.bytes, Some(io::ErrorKind::ResourceBusy)),
        (
            demand.handles - 1,
            demand.bytes,
            Some(io::ErrorKind::ResourceBusy),
        ),
        (demand.handles, 0, Some(io::ErrorKind::OutOfMemory)),
        (
            demand.handles,
            demand.bytes - 1,
            Some(io::ErrorKind::OutOfMemory),
        ),
        (demand.handles, demand.bytes, None),
        (demand.handles + 1, demand.bytes + 1, None),
        (demand.handles, demand.bytes + 1, None),
    ] {
        let budget = transport_budget(bytes);
        let admission = ApiAdmission::new(&budget, handles, 0);
        let client = expected
            .is_none()
            .then(|| connect_api(&root).unwrap().into_sync());
        let result = listener.accept(&admission, deadline(), None);
        let observed = result.as_ref().err().map(io::Error::kind);
        println!("handles {handles}, bytes {bytes}: expected {expected:?}, observed {observed:?}");
        assert_eq!(observed, expected);
        if let Ok(pending) = result {
            let client = client.as_ref().unwrap();
            client.writer(deadline(), None).write_all(b"x").unwrap();
            let authenticated = pending.authenticate(deadline(), None).unwrap();
            runtime.block_on(async {
                let mut server = authenticated.into_tokio().unwrap();
                let (mut first, mut next) = ([0], [0]);
                let mut cx = Context::from_waker(Waker::noop());
                let mut output = ReadBuf::new(&mut first);
                assert!(matches!(
                    Pin::new(&mut server).poll_read(&mut cx, &mut output),
                    Poll::Ready(Ok(()))
                ));
                assert_eq!(output.filled(), b"x");
                assert!(
                    Pin::new(&mut server)
                        .poll_read(&mut cx, &mut ReadBuf::new(&mut next))
                        .is_pending()
                );
                assert_eq!(admission.remaining_handles(), handles - demand.handles);
                println!(
                    "pending read: handles={}, credits={}",
                    current_process_usage().unwrap().handles,
                    admission.remaining_handles()
                );
                drop(server);
                // The runtime must still be able to schedule work while read
                // cancellation retires independently of the stream.
                tokio::task::yield_now().await;
            });
        }
        drop(client);
        let end = deadline();
        while admission.remaining_handles() != handles {
            assert!(Instant::now() < end, "pipe admission credit did not retire");
            thread::yield_now();
        }
        assert_eq!(current_process_usage().unwrap().handles, baseline);
    }

    let budget = transport_budget(demand.bytes);
    let admission = ApiAdmission::new(&budget, demand.handles, 0);
    // Fail connect before a client arrives and retry through the same account.
    assert_eq!(
        kind(listener.accept(&admission, Instant::now(), None)),
        io::ErrorKind::TimedOut,
    );
    assert_eq!(admission.remaining_handles(), demand.handles);
    // Let an accept wait for a client and expire, then open the next client
    // before accepting again to check that the instance is already listening.
    assert_eq!(
        kind(listener.accept(&admission, Instant::now() + Duration::from_secs(1), None)),
        io::ErrorKind::TimedOut,
    );
    assert_eq!(admission.remaining_handles(), demand.handles);
    let client = connect_api(&root).unwrap().into_sync();
    let pending = listener.accept(&admission, deadline(), None).unwrap();
    drop(client);
    assert_eq!(
        kind(pending.authenticate(deadline(), None)),
        io::ErrorKind::UnexpectedEof
    );
    assert_eq!(current_process_usage().unwrap().handles, baseline);
    assert_eq!(admission.remaining_handles(), demand.handles);
    let client = connect_api(&root).unwrap().into_sync();
    let pending = listener.accept(&admission, deadline(), None).unwrap();
    client.writer(deadline(), None).write_all(b"r").unwrap();
    drop((pending.authenticate(deadline(), None).unwrap(), client));
    assert_eq!(admission.remaining_handles(), demand.handles);
    assert_eq!(current_process_usage().unwrap().handles, baseline);
}

fn wait_text(path: &std::path::Path) -> String {
    let end = deadline();
    loop {
        match fs::read_to_string(path) {
            Ok(text) => return text,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                assert!(
                    Instant::now() < end,
                    "observer did not write {}",
                    path.display()
                );
                thread::sleep(Duration::from_millis(25));
            }
            Err(error) => panic!("read {}: {error}", path.display()),
        }
    }
}

fn pipe_exchange() -> PathBuf {
    PathBuf::from(
        std::env::var_os("NACRE_TEST_PIPE_EXCHANGE")
            .expect("set NACRE_TEST_PIPE_EXCHANGE to the pipe observer exchange"),
    )
}

fn owner_sid() -> String {
    let output = Command::new("whoami.exe")
        .args(["/user", "/fo", "csv", "/nh"])
        .output()
        .unwrap();
    assert!(output.status.success());
    String::from_utf8_lossy(&output.stdout)
        .split('"')
        .find(|field| field.starts_with("S-1-"))
        .unwrap()
        .to_owned()
}

fn request(exchange: &std::path::Path, label: &str, body: &str) -> String {
    let request = exchange.join(format!("{label}.request"));
    let stage = exchange.join(format!("{label}.stage"));
    let result = exchange.join(format!("{label}.result"));
    assert!(
        !request.exists() && !stage.exists() && !result.exists(),
        "stale {label} observer state"
    );
    fs::write(&stage, body).unwrap();
    fs::rename(&stage, &request).unwrap();
    wait_text(&result)
}

fn observer_result<'a>(label: &str, answer: &'a str) -> (&'a str, Vec<i32>) {
    let mut fields = answer.split_whitespace();
    let sid = fields.next().expect("observer SID");
    assert!(
        sid.starts_with("S-1-5-21-"),
        "{label}: expected a standard user SID, got {sid}"
    );
    let codes = fields.map(|part| part.parse::<i32>().unwrap()).collect();
    (sid, codes)
}

#[test]
fn win_pipe_second_sid_and_unauthorized_instance() {
    let exchange = pipe_exchange();
    let listener = ApiListener::bind().unwrap();
    let sidecar = SidecarListener::bind().unwrap();
    let owner = owner_sid();
    let answer = request(
        &exchange,
        "second-sid",
        &format!("{}\n{}", listener.address(), sidecar.address()),
    );
    let (other, codes) = observer_result("second SID", &answer);
    assert_ne!(other, owner);
    println!(
        "second SID API open/API instance creation/sidecar open: expected three access denials, observed {codes:?}"
    );
    assert_eq!(codes, [ERROR_ACCESS_DENIED as i32; 3]);
    assert!(raw_open(&listener.address().to_string(), SECURITY_IDENTIFICATION).is_ok());
    assert!(raw_open(&sidecar.address().to_string(), SECURITY_IDENTIFICATION).is_ok());
}

#[test]
fn win_pipe_remote_rejection_with_same_owner_control() {
    let exchange = pipe_exchange();
    let listener = ApiListener::bind().unwrap();
    let sidecar = SidecarListener::bind().unwrap();
    let control = format!(r"\\.\pipe\{}", tag());
    let _remote_enabled = with_owner_security(FILE_GENERIC_READ | FILE_GENERIC_WRITE, |security| {
        create_fixture_pipe(&control, true, PIPE_UNLIMITED_INSTANCES, 0, Some(security))
    })
    .unwrap();
    let answer = request(
        &exchange,
        "remote",
        &format!("{control}\n{}\n{}", listener.address(), sidecar.address()),
    );
    let (_observer_sid, codes) = observer_result("remote", &answer);
    assert_ne!(
        std::env::var("COMPUTERNAME").unwrap().to_uppercase(),
        wait_text(&exchange.join("remote.host"))
            .trim()
            .to_uppercase(),
        "the observer must be on a second Windows host",
    );
    println!(
        "same-SID remote control/API/sidecar opens: expected success/access denied/access denied, observed {codes:?}"
    );
    assert_eq!(
        codes,
        [0, ERROR_ACCESS_DENIED as i32, ERROR_ACCESS_DENIED as i32]
    );
    assert!(raw_open(&listener.address().to_string(), SECURITY_IDENTIFICATION).is_ok());
    assert!(raw_open(&sidecar.address().to_string(), SECURITY_IDENTIFICATION).is_ok());
}

#[test]
fn win_api_client_turnover_and_cancelled_accept_recovery() {
    const CHILD: &str = "NACRE_PIPE_CLIENT_CHILD";
    if let Some(path) = std::env::var_os(CHILD) {
        let root = Directory::open_private(&PathBuf::from(path)).unwrap();
        let client = connect_api(&root).unwrap().into_sync();
        client.writer(deadline(), None).write_all(b"c").unwrap();
        println!("\nPIPE CLIENT READY");
        io::stdout().flush().unwrap();
        loop {
            thread::park();
            std::hint::black_box(&client);
        }
    }

    let (fixture, root) = Fixture::new();
    let lease = Lease::acquire_writer(&root).unwrap();
    let mut listener = ApiListener::bind().unwrap();
    listener.publish(&root, &lease).unwrap();

    let cancel = Cancellation::new().unwrap();
    cancel.cancel().unwrap();
    assert_eq!(
        kind(listener.accept_with_credit((), deadline(), Some(&cancel))),
        io::ErrorKind::Interrupted,
    );

    for capture in [false, true] {
        let child = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "win_api_client_turnover_and_cancelled_accept_recovery",
                "--nocapture",
            ])
            .env(CHILD, &fixture.0)
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut child = ChildGuard(child);
        let stdout = child.0.stdout.take().unwrap();
        let (send, receive) = mpsc::channel();
        let output = thread::spawn(move || {
            for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                if line == "PIPE CLIENT READY" {
                    send.send(()).unwrap();
                    break;
                }
            }
        });
        receive.recv_timeout(WATCHDOG).unwrap();
        let pending = capture.then(|| listener.accept_with_credit((), deadline(), None).unwrap());
        child.0.kill().unwrap();
        assert!(!child.0.wait().unwrap().success());
        output.join().unwrap();

        if let Some(pending) = pending {
            let error = pending.authenticate(deadline(), None).err().unwrap();
            println!("client exited after capture: expected denial, observed {error}");
            assert!(matches!(
                error.kind(),
                io::ErrorKind::PermissionDenied | io::ErrorKind::UnexpectedEof
            ));
        } else {
            let error = listener
                .accept_with_credit((), deadline(), None)
                .err()
                .unwrap();
            println!("client exited before capture: expected refusal, observed {error}");
        }

        let client = connect_api(&root).unwrap().into_sync();
        let pending = listener.accept_with_credit((), deadline(), None).unwrap();
        client.writer(deadline(), None).write_all(b"r").unwrap();
        assert!(pending.authenticate(deadline(), None).is_ok());
    }
}
