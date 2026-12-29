//! Owner-only local byte pipes for the API and sidecar.

use std::{
    ffi::c_void,
    fmt,
    io::{self, Read, Write},
    mem::size_of,
    num::NonZeroUsize,
    os::windows::io::{AsHandle, AsRawHandle, BorrowedHandle, OwnedHandle},
    pin::Pin,
    ptr::{null, null_mut},
    sync::{Arc, Mutex},
    task::{Context, Poll, Waker},
    time::Instant,
};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use windows_sys::Win32::{
    Foundation::{
        ERROR_BROKEN_PIPE, ERROR_IO_PENDING, ERROR_NO_DATA, ERROR_OPERATION_ABORTED,
        ERROR_PIPE_CONNECTED, ERROR_PIPE_LISTENING, ERROR_PIPE_NOT_CONNECTED,
    },
    Storage::FileSystem::{
        CreateFileW, FILE_CREATE_PIPE_INSTANCE, FILE_FLAG_FIRST_PIPE_INSTANCE,
        FILE_FLAG_OVERLAPPED, FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_WRITE_DATA,
        OPEN_EXISTING, PIPE_ACCESS_DUPLEX, ReadFile, SECURITY_IDENTIFICATION,
        SECURITY_SQOS_PRESENT, WriteFile,
    },
    System::{
        IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED},
        Pipes::{
            ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, GetNamedPipeInfo, PIPE_NOWAIT,
            PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE,
            PIPE_UNLIMITED_INSTANCES, PIPE_WAIT, PeekNamedPipe, SetNamedPipeHandleState,
        },
        Threading::{
            CancelThreadpoolIo, CloseThreadpoolIo, CreateEventW, CreateThreadpoolIo,
            DisassociateCurrentThreadFromCallback, PTP_CALLBACK_INSTANCE, PTP_IO,
            StartThreadpoolIo,
        },
    },
};

use crate::budget::{Budget, MemoryBytes, Request, Reservation};

use super::{
    check,
    commit::{Barrier, PublishError, publish_record},
    files::{Directory, FileIdentity, Name, ReaderShare, dos_device},
    lease::Lease,
    peer::{End, PeerProcess, require_process_thread},
    process::{Cancellation, ProcessIdentity, owned, wait_ready},
    security::{denied, ensure_default_owner, with_owner_security},
};

const LOCAL_PIPE_PREFIX: &str = r"\\.\pipe\";
const API_PREFIX: &str = r"\\.\pipe\nacre-api-";
const SIDECAR_PREFIX: &str = r"\\.\pipe\nacre-p2p-";
const NONCE_BYTES: usize = 16;
const MAX_NAME_UNITS: usize = 256;
const PIPE_BUFFER_BYTES: u32 = 4096;

// The server requires the create-instance bit. Clients request explicit data
// rights, because FILE_GENERIC_WRITE includes that same bit.
pub(super) const SERVER_ACCESS: u32 =
    FILE_GENERIC_READ | FILE_GENERIC_WRITE | FILE_CREATE_PIPE_INSTANCE;
const CLIENT_ACCESS: u32 = FILE_GENERIC_READ | FILE_WRITE_DATA;

/// Private, Windows-only name for the API endpoint record.
pub const RENDEZVOUS_FILE: &str = "api.rendezvous";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Namespace {
    Api,
    Sidecar,
}

/// A local pipe address with a case-canonical nonce and no provision for
/// remote or arbitrary device names.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Address {
    namespace: Namespace,
    nonce: [u8; NONCE_BYTES],
}

impl Address {
    fn fresh(namespace: Namespace) -> io::Result<Self> {
        let mut nonce = [0; NONCE_BYTES];
        getrandom::fill(&mut nonce).map_err(io::Error::other)?;
        Ok(Self { namespace, nonce })
    }

    /// Parse the address delivered to the sidecar for this launch.
    pub fn parse_sidecar(address: &str) -> io::Result<Self> {
        let invalid =
            || io::Error::new(io::ErrorKind::InvalidInput, "invalid sidecar pipe address");
        let text = address.strip_prefix(SIDECAR_PREFIX).ok_or_else(invalid)?;
        let bytes: &[u8; NONCE_BYTES * 2] = text.as_bytes().try_into().map_err(|_| invalid())?;
        let mut nonce = [0; NONCE_BYTES];
        for (byte, digits) in nonce.iter_mut().zip(bytes.as_chunks::<2>().0) {
            let digit = |n| match n {
                b'0'..=b'9' => Ok(n - b'0'),
                b'a'..=b'f' => Ok(n - b'a' + 10),
                _ => Err(invalid()),
            };
            *byte = digit(digits[0])? << 4 | digit(digits[1])?;
        }
        Ok(Self {
            namespace: Namespace::Sidecar,
            nonce,
        })
    }

    fn wide(self) -> io::Result<Vec<u16>> {
        wide_name(&self.to_string())
    }
}

impl fmt::Display for Address {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        output.write_str(match self.namespace {
            Namespace::Api => API_PREFIX,
            Namespace::Sidecar => SIDECAR_PREFIX,
        })?;
        for byte in self.nonce {
            write!(output, "{byte:02x}")?;
        }
        Ok(())
    }
}

fn wide_name(name: &str) -> io::Result<Vec<u16>> {
    let invalid = || {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid local pipe name or size",
        )
    };
    let suffix = name.strip_prefix(LOCAL_PIPE_PREFIX).ok_or_else(invalid)?;
    if suffix.is_empty() || suffix.contains(['\\', '\0']) {
        return Err(invalid());
    }
    if suffix.encode_utf16().count() > MAX_NAME_UNITS.saturating_sub(pipe_prefix_units()?) {
        return Err(invalid());
    }
    Ok(name.encode_utf16().chain([0]).collect())
}

fn pipe_prefix_units() -> io::Result<usize> {
    // Query the current DOS device mapping before counting the full native
    // name. The Win32 spelling has its own documented limit as well.
    let pipe = dos_device(&b"PIPE\0".map(u16::from))?;
    let native_prefix = pipe.len() + usize::from(pipe.last() != Some(&u16::from(b'\\')));
    Ok(LOCAL_PIPE_PREFIX.len().max(native_prefix))
}

#[allow(unsafe_code)]
fn create_instance(address: Address, first: bool) -> io::Result<OwnedHandle> {
    require_process_thread()?;
    let name = address.wide()?;
    let mode = PIPE_ACCESS_DUPLEX
        | FILE_FLAG_OVERLAPPED
        | if first {
            FILE_FLAG_FIRST_PIPE_INSTANCE
        } else {
            0
        };
    let instances = match address.namespace {
        Namespace::Api => PIPE_UNLIMITED_INSTANCES,
        Namespace::Sidecar => 1,
    };
    with_owner_security(SERVER_ACCESS, |security| {
        // SAFETY: The address and explicit noninheritable security descriptor
        // live through the synchronous create. Both endpoints need buffering
        // so an initial write can complete before the peer reads.
        owned(unsafe {
            CreateNamedPipeW(
                name.as_ptr(),
                mode,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                instances,
                PIPE_BUFFER_BYTES,
                PIPE_BUFFER_BYTES,
                0,
                security,
            )
        })
    })
}

#[allow(unsafe_code)]
fn open_client(address: Address) -> io::Result<OwnedHandle> {
    require_process_thread()?;
    ensure_default_owner()?;
    let name = address.wide()?;
    // SAFETY: The local address is terminated. No inheritable handle or
    // impersonation-level token is offered to the listener.
    owned(unsafe {
        CreateFileW(
            name.as_ptr(),
            CLIENT_ACCESS,
            0,
            null(),
            OPEN_EXISTING,
            FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
            null_mut(),
        )
    })
}

#[allow(unsafe_code)]
fn overlapped(
    pipe: BorrowedHandle<'_>,
    deadline: Instant,
    cancel: Option<&Cancellation>,
    start: impl FnOnce(*mut OVERLAPPED) -> i32,
) -> io::Result<u32> {
    if Instant::now() >= deadline {
        return Err(io::ErrorKind::TimedOut.into());
    }
    if let Some(cancel) = cancel {
        match wait_ready(cancel.as_handle(), Instant::now(), None) {
            Ok(()) => return Err(io::ErrorKind::Interrupted.into()),
            Err(error) if error.kind() == io::ErrorKind::TimedOut => {}
            Err(error) => return Err(error),
        }
    }

    // SAFETY: The unnamed event and OVERLAPPED are dedicated to this operation.
    let event = owned(unsafe { CreateEventW(null(), 1, 0, null()) })?;
    let mut operation = OVERLAPPED {
        hEvent: event.as_raw_handle(),
        ..Default::default()
    };
    let operation = &mut operation as *mut OVERLAPPED;
    let handle = pipe.as_raw_handle();
    let mut count = 0;
    if start(operation) != 0 {
        // SAFETY: An immediate success has already completed the operation.
        check(unsafe { GetOverlappedResult(handle, operation, &mut count, 0) })?;
        return Ok(count);
    }
    let error = io::Error::last_os_error();
    if error.raw_os_error() != Some(ERROR_IO_PENDING as i32) {
        return Err(error);
    }

    let wait = wait_ready(event.as_handle(), deadline, cancel);
    if wait.is_err() {
        // SAFETY: The operation and its buffers are still live. Completion
        // can win the race with cancellation, including ERROR_NOT_FOUND.
        unsafe { CancelIoEx(handle, operation) };
    }
    // SAFETY: Always drain a pending operation, including after cancellation
    // or a wait error. Neither the event nor the borrowed buffer can escape.
    match check(unsafe { GetOverlappedResult(handle, operation, &mut count, 1) }) {
        Ok(()) => Ok(count),
        Err(error) if error.raw_os_error() == Some(ERROR_OPERATION_ABORTED as i32) => {
            wait.and(Err(error))
        }
        Err(error) => Err(error),
    }
}

#[allow(unsafe_code)]
fn connect(
    instance: BorrowedHandle<'_>,
    deadline: Instant,
    cancel: Option<&Cancellation>,
) -> io::Result<()> {
    // SAFETY: The overlapped operation owns the wait and completion drain.
    match overlapped(instance, deadline, cancel, |op| unsafe {
        ConnectNamedPipe(instance.as_raw_handle(), op)
    }) {
        Ok(_) => Ok(()),
        Err(error) if error.raw_os_error() == Some(ERROR_PIPE_CONNECTED as i32) => Ok(()),
        Err(error) => Err(error),
    }
}

#[allow(unsafe_code)]
fn relisten(instance: BorrowedHandle<'_>) -> io::Result<()> {
    let handle = instance.as_raw_handle();
    // SAFETY: This event is dedicated to the rearm call below.
    let event = owned(unsafe { CreateEventW(null(), 1, 0, null()) })?;
    let mut operation = OVERLAPPED {
        hEvent: event.as_raw_handle(),
        ..Default::default()
    };

    // SAFETY: Any previous connect has been drained, and this server handle
    // has no concurrent operations.
    match check(unsafe { DisconnectNamedPipe(handle) }) {
        Err(error) if error.raw_os_error() == Some(ERROR_PIPE_NOT_CONNECTED as i32) => {}
        result => result?,
    }

    // Disconnect leaves the instance unavailable to CreateFile. A single
    // PIPE_NOWAIT connect moves it to listening without waiting for a client.
    // SAFETY: The mode arguments are read during the calls. PIPE_NOWAIT
    // guarantees that ConnectNamedPipe finishes before the event goes away.
    let listen = unsafe {
        check(SetNamedPipeHandleState(
            handle,
            &PIPE_NOWAIT,
            null(),
            null(),
        ))?;
        let listen = check(ConnectNamedPipe(handle, &mut operation));
        check(SetNamedPipeHandleState(handle, &PIPE_WAIT, null(), null()))?;
        listen
    };
    match listen {
        Err(error)
            if matches!(
                error.raw_os_error().map(|code| code as u32),
                Some(ERROR_PIPE_LISTENING | ERROR_PIPE_CONNECTED)
            ) =>
        {
            Ok(())
        }
        result => result,
    }
}

fn transfer_size(length: usize) -> u32 {
    // ReadFile/WriteFile take a DWORD. A larger buffer is handled as a short
    // transfer, which std's read_exact/write_all already support.
    u32::try_from(length).unwrap_or(u32::MAX)
}

fn eof(error: &io::Error) -> bool {
    error.raw_os_error().is_some_and(|code| {
        [ERROR_BROKEN_PIPE, ERROR_NO_DATA, ERROR_PIPE_NOT_CONNECTED].contains(&(code as u32))
    })
}

// std's exact read/write adapters retry Interrupted. Cancellation of this
// stream operation must end those loops, including when a frame is partial.
fn stream_error(error: io::Error) -> io::Error {
    if error.kind() == io::ErrorKind::Interrupted {
        io::Error::new(io::ErrorKind::ConnectionAborted, error)
    } else {
        error
    }
}

#[allow(unsafe_code)]
fn read(
    handle: BorrowedHandle<'_>,
    buffer: &mut [u8],
    deadline: Instant,
    cancel: Option<&Cancellation>,
) -> io::Result<usize> {
    if buffer.is_empty() {
        return Ok(0);
    }
    let size = transfer_size(buffer.len());
    // SAFETY: The buffer is writable, covers size and remains live through
    // completion (including cancellation).
    match overlapped(handle, deadline, cancel, |op| unsafe {
        ReadFile(
            handle.as_raw_handle(),
            buffer.as_mut_ptr(),
            size,
            null_mut(),
            op,
        )
    }) {
        Ok(count) => Ok(count as usize),
        Err(error) if eof(&error) => Ok(0),
        Err(error) => Err(stream_error(error)),
    }
}

#[allow(unsafe_code)]
fn write(
    handle: BorrowedHandle<'_>,
    buffer: &[u8],
    deadline: Instant,
    cancel: Option<&Cancellation>,
) -> io::Result<usize> {
    if buffer.is_empty() {
        return Ok(0);
    }
    let size = transfer_size(buffer.len());
    // SAFETY: The buffer is readable, covers size and remains live through
    // completion (including cancellation).
    overlapped(handle, deadline, cancel, |op| unsafe {
        WriteFile(
            handle.as_raw_handle(),
            buffer.as_ptr(),
            size,
            null_mut(),
            op,
        )
    })
    .map(|count| count as usize)
    .map_err(stream_error)
}

/// An overlapped, verified stream for the synchronous supervisor. One reader
/// and one writer can work in parallel. Each framing loop owns its direction.
pub struct SyncPipe {
    pipe: OwnedHandle,
    peer: PeerProcess,
}

impl SyncPipe {
    pub fn peer(&self) -> &PeerProcess {
        &self.peer
    }

    pub fn reader<'a>(
        &'a self,
        deadline: Instant,
        cancel: Option<&'a Cancellation>,
    ) -> impl Read + 'a {
        PipeRead {
            pipe: self.pipe.as_handle(),
            deadline,
            cancel,
        }
    }

    pub fn writer<'a>(
        &'a self,
        deadline: Instant,
        cancel: Option<&'a Cancellation>,
    ) -> impl Write + 'a {
        PipeWrite {
            pipe: self.pipe.as_handle(),
            peer: &self.peer,
            deadline,
            cancel,
        }
    }

    /// Non-consuming probe for the supervisor's pre-Ready state.
    #[allow(unsafe_code)]
    pub fn pending_bytes(&self) -> io::Result<u32> {
        let mut bytes = 0;
        // SAFETY: No buffer is needed for the byte count; bytes is writable.
        check(unsafe {
            PeekNamedPipe(
                self.pipe.as_raw_handle(),
                null_mut(),
                0,
                null_mut(),
                &mut bytes,
                null_mut(),
            )
        })?;
        Ok(bytes)
    }
}

struct PipeRead<'a> {
    pipe: BorrowedHandle<'a>,
    deadline: Instant,
    cancel: Option<&'a Cancellation>,
}

impl Read for PipeRead<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        read(self.pipe, buffer, self.deadline, self.cancel)
    }
}

struct PipeWrite<'a> {
    pipe: BorrowedHandle<'a>,
    peer: &'a PeerProcess,
    deadline: Instant,
    cancel: Option<&'a Cancellation>,
}

impl Write for PipeWrite<'_> {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.peer.check_live()?;
        write(self.pipe, buffer, self.deadline, self.cancel)
    }

    fn flush(&mut self) -> io::Result<()> {
        // The adapter has no user-space buffer. FlushFileBuffers would wait
        // for the other end to read with no overlapped cancellation.
        Ok(())
    }
}

/// A fresh, one-connection endpoint for a supervised child.
pub struct SidecarListener {
    address: Address,
    instance: OwnedHandle,
}

impl SidecarListener {
    pub fn bind() -> io::Result<Self> {
        let address = Address::fresh(Namespace::Sidecar)?;
        Ok(Self {
            address,
            instance: create_instance(address, true)?,
        })
    }

    pub fn address(&self) -> Address {
        self.address
    }

    /// The caller obtains expected_child from the process it launched.
    /// On any failure, the launch and its endpoint are discarded together.
    pub fn accept(
        self,
        expected_child: ProcessIdentity,
        deadline: Instant,
        cancel: Option<&Cancellation>,
    ) -> io::Result<SyncPipe> {
        connect(self.instance.as_handle(), deadline, cancel)?;
        let peer =
            PeerProcess::capture(self.instance.as_handle(), End::Client, Some(expected_child))?;
        Ok(SyncPipe {
            pipe: self.instance,
            peer,
        })
    }
}

/// Create a preconnected synchronous byte pipe whose child end can become stdin.
#[allow(unsafe_code)]
pub fn sidecar_storage_pair() -> io::Result<(std::fs::File, std::fs::File)> {
    require_process_thread()?;
    let name = Address::fresh(Namespace::Sidecar)?.wide()?;
    let server = with_owner_security(SERVER_ACCESS, |security| {
        // SAFETY: use an explicit owner descriptor and a terminated local name.
        owned(unsafe {
            CreateNamedPipeW(
                name.as_ptr(),
                PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                1,
                PIPE_BUFFER_BYTES,
                PIPE_BUFFER_BYTES,
                0,
                security,
            )
        })
    })?;
    // SAFETY: both ends are opened by the current process. The client handle is
    // noninheritable until Launch duplicates it into a private handle list.
    let client = owned(unsafe {
        CreateFileW(
            name.as_ptr(),
            CLIENT_ACCESS,
            0,
            null(),
            OPEN_EXISTING,
            SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
            null_mut(),
        )
    })?;
    // SAFETY: the synchronous server is already connected to our client.
    if unsafe { ConnectNamedPipe(server.as_raw_handle(), null_mut()) } == 0 {
        let error = io::Error::last_os_error();
        if error.raw_os_error() != Some(ERROR_PIPE_CONNECTED as i32) {
            return Err(error);
        }
    }
    let mut pid = 0;
    // SAFETY: pid is a writable slot and the server endpoint is connected.
    check(unsafe {
        windows_sys::Win32::System::Pipes::GetNamedPipeClientProcessId(
            server.as_raw_handle(),
            &mut pid,
        )
    })?;
    if pid != std::process::id() {
        return Err(denied("unexpected storage pipe client process"));
    }
    Ok((server.into(), client.into()))
}

/// Open the child end of a sidecar launch with a verified server process.
pub fn connect_sidecar(address: Address, expected_server: ProcessIdentity) -> io::Result<SyncPipe> {
    if address.namespace != Namespace::Sidecar {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let pipe = open_client(address)?;
    let peer = PeerProcess::capture(pipe.as_handle(), End::Server, Some(expected_server))?;
    Ok(SyncPipe { pipe, peer })
}

/// A rotating API listener. Run accept on a blocking thread. Pass a reserved
/// connection credit; the returned connection holds it through dispatch.
pub struct ApiListener {
    address: Address,
    instance: OwnedHandle,
    buffers: PipeBuffers,
    needs_relisten: bool,
}

impl ApiListener {
    pub fn bind() -> io::Result<Self> {
        let address = Address::fresh(Namespace::Api)?;
        let instance = create_instance(address, true)?;
        let buffers = PipeBuffers::measure(instance.as_handle())?;
        Ok(Self {
            address,
            instance,
            buffers,
            needs_relisten: false,
        })
    }

    pub fn address(&self) -> Address {
        self.address
    }

    pub fn publish(&self, root: &Directory, lease: &Lease) -> Result<(), PublishError> {
        self.publish_with(root, lease, &mut |_| Ok(()))
    }

    fn publish_with(
        &self,
        root: &Directory,
        lease: &Lease,
        hook: &mut impl FnMut(Barrier) -> io::Result<()>,
    ) -> Result<(), PublishError> {
        let record = Rendezvous {
            nonce: self.address.nonce,
            root: root.identity(),
            process: PeerProcess::current_identity()?,
        };
        let name = Name::text(RENDEZVOUS_FILE)?;
        publish_record(root, &name, lease, &record.encode(), hook).map(|_| ())
    }

    /// Transport resources needed in addition to the listening instance.
    pub fn demand(&self) -> ApiDemand {
        self.buffers.demand()
    }

    /// Acquire a measured admission guard before starting the native accept.
    pub fn accept(
        &mut self,
        admission: &ApiAdmission<'_>,
        deadline: Instant,
        cancel: Option<&Cancellation>,
    ) -> io::Result<PendingApi<ApiCredit>> {
        let (buffers, credit) = admission.reserve(self.buffers)?;
        self.accept_inner((Some(buffers), credit), deadline, cancel)
    }

    /// Low-level rotation for consumers with their own admission account.
    pub fn accept_with_credit<C>(
        &mut self,
        credit: C,
        deadline: Instant,
        cancel: Option<&Cancellation>,
    ) -> io::Result<PendingApi<C>> {
        self.accept_inner((None, credit), deadline, cancel)
    }

    fn accept_inner<C>(
        &mut self,
        resources: (Option<IoBuffers>, C),
        deadline: Instant,
        cancel: Option<&Cancellation>,
    ) -> io::Result<PendingApi<C>> {
        require_process_thread()?;
        if self.needs_relisten {
            relisten(self.instance.as_handle())?;
            self.needs_relisten = false;
        }
        let accepted = connect(self.instance.as_handle(), deadline, cancel).and_then(|()| {
            let peer = PeerProcess::capture(self.instance.as_handle(), End::Client, None)?;
            // The currently connected instance pins the name until its
            // successor exists. If creation fails, recycle this instance.
            let next = create_instance(self.address, false)?;
            if PipeBuffers::measure(next.as_handle())? != self.buffers {
                return Err(io::Error::other("successor pipe buffer quotas changed"));
            }
            Ok((peer, next))
        });
        match accepted {
            Ok((peer, next)) => Ok(PendingApi {
                pipe: std::mem::replace(&mut self.instance, next),
                peer,
                resources,
                buffers: self.buffers,
            }),
            Err(error) => {
                let reset = relisten(self.instance.as_handle());
                self.needs_relisten = reset.is_err();
                reset?;
                Err(error)
            }
        }
    }
}

/// Peak incremental transport demand for one admitted server connection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ApiDemand {
    pub handles: u32,
    pub bytes: u64,
}

/// Caller-owned capacity for the accepting endpoint. Pass a Windows memory
/// account sampling live headroom and the caller's reservable handle allowance.
/// Create one admission account for listeners drawing on the same handle supply.
pub struct ApiAdmission<'a> {
    memory: &'a Budget,
    handles: Arc<Mutex<u32>>,
    application_bytes: u64,
}

impl<'a> ApiAdmission<'a> {
    pub fn new(memory: &'a Budget, handle_credits: u32, application_bytes: u64) -> Self {
        Self {
            memory,
            handles: Arc::new(Mutex::new(handle_credits)),
            application_bytes,
        }
    }

    pub fn remaining_handles(&self) -> u32 {
        *self
            .handles
            .lock()
            .unwrap_or_else(|error| error.into_inner())
    }

    fn reserve(&self, buffers: PipeBuffers) -> io::Result<(IoBuffers, ApiCredit)> {
        let demand = buffers.demand();
        let handles = PipeHandleCredit::reserve(&self.handles, demand.handles)?;
        let fixed_bytes = self
            .application_bytes
            .checked_add(demand.bytes)
            .ok_or(io::ErrorKind::InvalidInput)?;
        let mut memory = self
            .memory
            .try_reserve_with_status(&Request {
                fixed_bytes,
                setup_bytes: 0,
                workers: NonZeroUsize::MIN,
                max_buffers: 0,
                bytes_per_buffer: 0,
            })?
            .map_err(io::Error::from)?;
        // Release the scheduling slot now. The pipe keeps the byte charge
        // through native I/O retirement.
        drop(memory.split(0, 1));
        let sizes = buffers.sizes(End::Client);
        let bytes = sizes.0 as u64 + sizes.1 as u64;
        // Allocate and initialize the user-space buffers within the account's
        // measurement interval. Keep the kernel and application allowances
        // pending until their owners can report what the OS reflects.
        let (buffers, status) = memory.with_memory_handoff(
            MemoryBytes {
                physical: bytes,
                commit: bytes,
                address_space: bytes,
            },
            || IoBuffers::new(sizes),
        )?;
        status?;
        Ok((
            buffers,
            ApiCredit {
                _memory: memory,
                _handles: handles,
            },
        ))
    }
}

/// Owned charge held through authentication, async I/O and native retirement.
pub struct ApiCredit {
    _memory: Reservation,
    _handles: PipeHandleCredit,
}

struct PipeHandleCredit {
    pool: Arc<Mutex<u32>>,
    count: u32,
}

impl PipeHandleCredit {
    fn reserve(pool: &Arc<Mutex<u32>>, count: u32) -> io::Result<Self> {
        let mut available = pool.lock().unwrap_or_else(|error| error.into_inner());
        *available = available
            .checked_sub(count)
            .ok_or(io::ErrorKind::ResourceBusy)?;
        Ok(Self {
            pool: Arc::clone(pool),
            count,
        })
    }
}

impl Drop for PipeHandleCredit {
    fn drop(&mut self) {
        *self.pool.lock().unwrap_or_else(|error| error.into_inner()) += self.count;
    }
}

/// An accepted API connection with process evidence. No stream access is
/// available until the first byte's actual client token has been checked.
pub struct PendingApi<C> {
    pipe: OwnedHandle,
    peer: PeerProcess,
    resources: (Option<IoBuffers>, C),
    buffers: PipeBuffers,
}

impl<C> PendingApi<C> {
    /// Run on a blocking thread. The first byte is replayed to the HTTP reader
    /// after registration. The authentication read is the only read submitted
    /// before the token check.
    pub fn authenticate(
        self,
        deadline: Instant,
        cancel: Option<&Cancellation>,
    ) -> io::Result<AuthenticatedApi<C>> {
        require_process_thread()?;
        let mut first = [0];
        if read(self.pipe.as_handle(), &mut first, deadline, cancel)? == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        self.peer.verify_read(self.pipe.as_handle())?;
        Ok(AuthenticatedApi {
            connection: self,
            first: first[0],
        })
    }
}

/// An API connection whose initial byte has a verified client token.
pub struct AuthenticatedApi<C> {
    connection: PendingApi<C>,
    first: u8,
}

impl<C> AuthenticatedApi<C> {
    /// Convert to a stream implementing Tokio's async I/O traits.
    pub fn into_tokio(self) -> io::Result<ApiServer<C>>
    where
        C: Send + Sync + 'static,
    {
        self.connection
            .peer
            .recheck(self.connection.pipe.as_handle(), End::Client)?;
        let PendingApi {
            pipe,
            peer,
            resources,
            buffers,
        } = self.connection;
        ApiStream::new(
            pipe,
            peer,
            resources,
            Some(self.first),
            buffers.sizes(End::Client),
        )
    }
}

const RECORD_MAGIC: [u8; 8] = *b"NCRPIPE\x01";
const RECORD_LEN: usize = 60;

#[derive(Clone, Copy, Eq, PartialEq)]
struct Rendezvous {
    nonce: [u8; NONCE_BYTES],
    root: FileIdentity,
    process: ProcessIdentity,
}

impl Rendezvous {
    fn encode(self) -> [u8; RECORD_LEN] {
        let mut bytes = [0; RECORD_LEN];
        bytes[..8].copy_from_slice(&RECORD_MAGIC);
        bytes[8..24].copy_from_slice(&self.nonce);
        bytes[24..32].copy_from_slice(&self.root.volume_serial.to_le_bytes());
        bytes[32..48].copy_from_slice(&self.root.id);
        bytes[48..52].copy_from_slice(&self.process.pid.to_le_bytes());
        bytes[52..].copy_from_slice(&self.process.created.to_le_bytes());
        bytes
    }

    fn decode(bytes: [u8; RECORD_LEN]) -> io::Result<Self> {
        let record = Self {
            nonce: bytes[8..24].try_into().unwrap(),
            root: FileIdentity {
                volume_serial: u64::from_le_bytes(bytes[24..32].try_into().unwrap()),
                id: bytes[32..48].try_into().unwrap(),
            },
            process: ProcessIdentity {
                pid: u32::from_le_bytes(bytes[48..52].try_into().unwrap()),
                created: u64::from_le_bytes(bytes[52..].try_into().unwrap()),
            },
        };
        if bytes[..8] != RECORD_MAGIC || record.process.pid == 0 || record.process.created == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid API rendezvous",
            ));
        }
        Ok(record)
    }
}

fn read_record(
    root: &Directory,
    name: &Name,
    share: ReaderShare,
) -> io::Result<(super::files::PinnedFile, Rendezvous)> {
    root.revalidate()?;
    let file = root.open_read(name, share)?;
    let stamp = file.stamp()?.require_single_link()?;
    if stamp.length != RECORD_LEN as u64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid API rendezvous size",
        ));
    }
    let mut bytes = [0; RECORD_LEN];
    file.io().read_exact_at(0, &mut bytes)?;
    let record = Rendezvous::decode(bytes)?;
    if record.root != root.identity() {
        return Err(denied("API rendezvous belongs to a different root"));
    }
    root.verify_name(name, file.identity())?
        .require_single_link()?;
    Ok((file, record))
}

/// The API endpoint published under a checked data root: its rendezvous
/// file and record (pipe nonce and server process). Two observations are
/// equal only for the same publication, so a caller can tell that the
/// daemon behind a root was replaced between two checks, as a Unix socket's
/// inode tells it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ApiIdentity {
    file: FileIdentity,
    nonce: [u8; NONCE_BYTES],
    process: ProcessIdentity,
}

/// Observe the API endpoint published under the checked data root without
/// connecting to it. A missing rendezvous is `NotFound`.
pub fn api_identity(root: &Directory) -> io::Result<ApiIdentity> {
    let name = Name::text(RENDEZVOUS_FILE)?;
    let (file, record) = read_record(root, &name, ReaderShare::Replaceable)?;
    Ok(ApiIdentity {
        file: file.identity(),
        nonce: record.nonce,
        process: record.process,
    })
}

/// Open the API endpoint published under the checked data root. A successful
/// result retains the same connected handle used for all peer checks. No
/// request bytes are written by this operation. A busy listener is retryable.
pub fn connect_api(root: &Directory) -> io::Result<ApiConnector> {
    require_process_thread()?;
    let name = Name::text(RENDEZVOUS_FILE)?;
    let (observed_file, observed) = read_record(root, &name, ReaderShare::Replaceable)?;
    let pipe = open_client(Address {
        namespace: Namespace::Api,
        nonce: observed.nonce,
    })?;
    let peer = PeerProcess::capture(pipe.as_handle(), End::Server, Some(observed.process))?;
    let _current = confirm_record(root, &name, observed_file.identity(), observed)?;
    peer.recheck(pipe.as_handle(), End::Server)?;
    Ok(ApiConnector(SyncPipe { pipe, peer }))
}

fn confirm_record(
    root: &Directory,
    name: &Name,
    observed_file: FileIdentity,
    observed: Rendezvous,
) -> io::Result<super::files::PinnedFile> {
    let (file, record) = read_record(root, name, ReaderShare::Pinned)?;
    if observed_file != file.identity() || observed != record {
        return Err(denied("API rendezvous changed during connection"));
    }
    root.revalidate()?;
    Ok(file)
}

/// A verified API client awaiting use by a synchronous client or Tokio.
pub struct ApiConnector(SyncPipe);

impl ApiConnector {
    pub fn into_sync(self) -> SyncPipe {
        self.0
    }

    /// Convert to a stream implementing Tokio's async I/O traits.
    pub fn into_tokio(self) -> io::Result<ApiClient> {
        let SyncPipe { pipe, peer } = self.0;
        peer.recheck(pipe.as_handle(), End::Server)?;
        let buffers = PipeBuffers::measure(pipe.as_handle())?;
        ApiStream::new(pipe, peer, (None, ()), None, buffers.sizes(End::Server))
    }
}

pub type ApiClient = ApiStream<()>;
pub type ApiServer<C> = ApiStream<C>;

#[derive(Clone, Copy, Eq, PartialEq)]
struct PipeBuffers {
    inbound: u32,
    outbound: u32,
}

impl PipeBuffers {
    #[allow(unsafe_code)]
    fn measure(pipe: BorrowedHandle<'_>) -> io::Result<Self> {
        let (mut inbound, mut outbound) = (0, 0);
        // SAFETY: The endpoint is borrowed and both quota outputs are writable.
        check(unsafe {
            GetNamedPipeInfo(
                pipe.as_raw_handle(),
                null_mut(),
                &mut outbound,
                &mut inbound,
                null_mut(),
            )
        })?;
        Ok(Self { inbound, outbound })
    }

    fn sizes(self, peer: End) -> (usize, usize) {
        let (read, write) = match peer {
            End::Client => (self.inbound, self.outbound),
            End::Server => (self.outbound, self.inbound),
        };
        // Byte streams can still make progress on a pipe with zero buffer quota.
        (read.max(1) as usize, write.max(1) as usize)
    }

    fn demand(self) -> ApiDemand {
        let (read, write) = self.sizes(End::Client);
        ApiDemand {
            // Successor and retained peer plus the two concurrent SID token
            // opens. The connect and authentication events are used in
            // separate phases and fit in the transient handle allowance.
            handles: 1 + 1 + 2,
            // One additional native instance and one buffer per async
            // direction. Include the Rust operation and completion storage.
            bytes: u64::from(self.inbound)
                + u64::from(self.outbound)
                + read as u64
                + write as u64
                + (size_of::<ApiStream<ApiCredit>>()
                    + size_of::<PipeIo<ApiCredit>>()
                    + 2 * (size_of::<PipeOperation<ApiCredit>>() + size_of::<Completion>()))
                    as u64,
        }
    }
}

/// A Tokio-compatible byte stream using native I/O completion callbacks.
/// Each submitted operation owns its buffer and another reference to the
/// endpoint. Dropping the stream requests cancellation and leaves retirement
/// to the callbacks, so the reactor can keep running.
pub struct ApiStream<C> {
    read: Option<Arc<Completion>>,
    write: Option<Arc<Completion>>,
    read_buffer: Option<Vec<u8>>,
    write_buffer: Option<Vec<u8>>,
    read_at: usize,
    read_end: usize,
    first: Option<u8>,
    endpoint: Arc<PipeIo<C>>,
}

struct IoBuffers {
    read: Vec<u8>,
    write: Vec<u8>,
}

impl IoBuffers {
    fn new((read, write): (usize, usize)) -> io::Result<Self> {
        fn buffer(size: usize) -> io::Result<Vec<u8>> {
            let mut buffer = Vec::new();
            buffer
                .try_reserve_exact(size)
                .map_err(|_| io::ErrorKind::OutOfMemory)?;
            buffer.resize(size, 0);
            Ok(buffer)
        }
        Ok(Self {
            read: buffer(read)?,
            write: buffer(write)?,
        })
    }
}

struct PipeIo<C> {
    pipe: Option<OwnedHandle>,
    registration: PTP_IO,
    peer: PeerProcess,
    _credit: C,
}

#[derive(Default)]
struct Completion(Mutex<CompletionState>);

#[derive(Default)]
struct CompletionState {
    result: Option<(Vec<u8>, io::Result<usize>)>,
    waker: Option<Waker>,
}

impl Completion {
    fn poll(&self, cx: &Context<'_>) -> Poll<(Vec<u8>, io::Result<usize>)> {
        let mut state = self.0.lock().unwrap_or_else(|error| error.into_inner());
        if let Some(result) = state.result.take() {
            return Poll::Ready(result);
        }
        state.waker = Some(cx.waker().clone());
        Poll::Pending
    }
}

#[repr(C)]
struct PipeOperation<C> {
    overlapped: OVERLAPPED,
    buffer: Vec<u8>,
    completion: Arc<Completion>,
    endpoint: Arc<PipeIo<C>>,
    reading: bool,
    length: usize,
}

impl<C: Send + Sync + 'static> PipeIo<C> {
    #[allow(unsafe_code)]
    fn register(pipe: &OwnedHandle) -> io::Result<PTP_IO> {
        // SAFETY: This owned pipe is overlapped, with no pending I/O or prior
        // completion-port registration. The operation pointer is the only context.
        let registration = unsafe {
            CreateThreadpoolIo(
                pipe.as_raw_handle(),
                Some(Self::complete),
                null_mut(),
                null(),
            )
        };
        if registration == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(registration)
    }

    #[allow(unsafe_code)]
    fn submit(
        self: &Arc<Self>,
        mut buffer: Vec<u8>,
        length: usize,
        reading: bool,
    ) -> Result<Arc<Completion>, (Vec<u8>, io::Error)> {
        assert!(length <= buffer.len());
        let completion = Arc::new(Completion::default());
        let data = buffer.as_mut_ptr();
        let size = transfer_size(length);
        let pipe = self.pipe.as_ref().expect("live pipe").as_raw_handle();
        let operation = Box::into_raw(Box::new(PipeOperation {
            overlapped: OVERLAPPED::default(),
            buffer,
            completion: Arc::clone(&completion),
            endpoint: Arc::clone(self),
            reading,
            length,
        }));
        // SAFETY: OVERLAPPED is the first field of the boxed repr(C) operation.
        // On accepted I/O the callback takes back the box, which pins the
        // buffer and retains the handle and credit. The caller still owns an
        // endpoint reference if completion runs before submission returns.
        let result = unsafe {
            StartThreadpoolIo(self.registration);
            if reading {
                ReadFile(pipe, data, size, null_mut(), operation.cast())
            } else {
                WriteFile(pipe, data, size, null_mut(), operation.cast())
            }
        };
        if result == 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(ERROR_IO_PENDING as i32) {
                // SAFETY: This failure queued no completion. Retire the start
                // notification and reclaim the operation here.
                let operation = unsafe {
                    CancelThreadpoolIo(self.registration);
                    Box::from_raw(operation)
                };
                return Err((operation.buffer, error));
            }
        }
        Ok(completion)
    }

    #[allow(unsafe_code)]
    unsafe extern "system" fn complete(
        instance: PTP_CALLBACK_INSTANCE,
        _: *mut c_void,
        operation: *mut c_void,
        status: u32,
        transferred: usize,
        _: PTP_IO,
    ) {
        // SAFETY: The completion port returns the pointer given to ReadFile
        // or WriteFile exactly once. Native access to the box has finished.
        let PipeOperation {
            buffer,
            completion,
            endpoint,
            reading,
            length,
            ..
        } = *unsafe { Box::from_raw(operation.cast::<PipeOperation<C>>()) };
        let result = if status != 0 {
            Err(io::Error::from_raw_os_error(status as i32))
        } else if transferred == length || (reading && transferred < length) {
            Ok(transferred)
        } else {
            Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "short pipe write or invalid read count",
            ))
        };
        let waker = {
            let mut state = completion
                .0
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            state.result = Some((buffer, result));
            state.waker.take()
        };
        drop(completion);
        // SAFETY: This is the running callback. It has finished with the
        // operation and can close the registration if this was the last owner.
        unsafe { DisassociateCurrentThreadFromCallback(instance) };
        drop(endpoint);
        if let Some(waker) = waker {
            waker.wake();
        }
    }
}

impl<C> Drop for PipeIo<C> {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        drop(self.pipe.take());
        // SAFETY: The last reference cannot go away with an outstanding
        // operation. The handle is closed before its registration.
        unsafe { CloseThreadpoolIo(self.registration) };
    }
}

impl<C: Send + Sync + 'static> ApiStream<C> {
    fn new(
        pipe: OwnedHandle,
        peer: PeerProcess,
        resources: (Option<IoBuffers>, C),
        first: Option<u8>,
        sizes: (usize, usize),
    ) -> io::Result<Self> {
        let (buffers, credit) = resources;
        let buffers = match buffers.map_or_else(|| IoBuffers::new(sizes), Ok) {
            Ok(buffers) => buffers,
            Err(error) => {
                drop((pipe, peer, credit));
                return Err(error);
            }
        };
        let registration = match PipeIo::<C>::register(&pipe) {
            Ok(registration) => registration,
            Err(error) => {
                drop((buffers, pipe, peer, credit));
                return Err(error);
            }
        };
        Ok(Self {
            read: None,
            write: None,
            read_buffer: Some(buffers.read),
            write_buffer: Some(buffers.write),
            read_at: 0,
            read_end: 0,
            first,
            endpoint: Arc::new(PipeIo {
                pipe: Some(pipe),
                registration,
                peer,
                _credit: credit,
            }),
        })
    }

    pub fn peer(&self) -> &PeerProcess {
        &self.endpoint.peer
    }
}

impl<C> Drop for ApiStream<C> {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        if self.read.is_some() || self.write.is_some() {
            let pipe = self
                .endpoint
                .pipe
                .as_ref()
                .expect("live pipe")
                .as_raw_handle();
            // SAFETY: The stream can issue no further operations. Each
            // submitted operation keeps the handle and its buffer alive
            // through its callback even if cancellation loses a race.
            unsafe { CancelIoEx(pipe, null()) };
        }
    }
}

impl<C: Send + Sync + 'static> AsyncRead for ApiStream<C> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if output.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if let Some(byte) = this.first.take() {
            output.put_slice(&[byte]);
            return Poll::Ready(Ok(()));
        }
        if this.read_at == this.read_end {
            if this.read.is_none() {
                let buffer = this.read_buffer.take().expect("idle read buffer");
                let size = buffer.len().min(output.remaining());
                this.read = match this.endpoint.submit(buffer, size, true) {
                    Ok(read) => Some(read),
                    Err((buffer, error)) => {
                        this.read_buffer = Some(buffer);
                        return Poll::Ready(if eof(&error) { Ok(()) } else { Err(error) });
                    }
                };
            }
            let (buffer, result) = std::task::ready!(this.read.as_ref().unwrap().poll(cx));
            this.read = None;
            this.read_buffer = Some(buffer);
            this.read_at = 0;
            this.read_end = 0;
            this.read_end = match result {
                Ok(count) => count,
                Err(error) if eof(&error) => return Poll::Ready(Ok(())),
                Err(error) => return Poll::Ready(Err(error)),
            };
        }
        let buffer = this.read_buffer.as_ref().expect("completed read buffer");
        let remaining = &buffer[this.read_at..this.read_end];
        let count = remaining.len().min(output.remaining());
        output.put_slice(&remaining[..count]);
        this.read_at += count;
        Poll::Ready(Ok(()))
    }
}

impl<C: Send + Sync + 'static> AsyncWrite for ApiStream<C> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buffer.is_empty() {
            return Poll::Ready(Ok(0));
        }
        std::task::ready!(self.as_mut().poll_flush(cx))?;
        let this = self.get_mut();
        this.peer().check_live()?;
        let mut copy = this.write_buffer.take().expect("idle write buffer");
        let count = buffer.len().min(copy.len());
        copy[..count].copy_from_slice(&buffer[..count]);
        match this.endpoint.submit(copy, count, false) {
            Ok(write) => {
                this.write = Some(write);
                Poll::Ready(Ok(count))
            }
            Err((copy, error)) => {
                this.write_buffer = Some(copy);
                Poll::Ready(Err(error))
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if let Some(write) = &this.write {
            let (buffer, result) = std::task::ready!(write.poll(cx));
            this.write = None;
            this.write_buffer = Some(buffer);
            result?;
        }
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // Native byte pipes have no write half-close. Flush the admitted
        // copy before the caller drops the full duplex stream.
        self.poll_flush(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use windows_sys::{
        Wdk::Foundation::{NtQueryObject, OBJECT_NAME_INFORMATION},
        Win32::Foundation::{RtlNtStatusToDosError, SetLastError},
    };

    fn end() -> Instant {
        Instant::now() + Duration::from_secs(10)
    }

    #[allow(unsafe_code)]
    fn probe_name(name: &str) -> io::Result<usize> {
        let wide: Vec<_> = name.encode_utf16().chain([0]).collect();
        let pipe = with_owner_security(SERVER_ACCESS, |security| {
            // SAFETY: The terminated name and descriptor live through the call.
            owned(unsafe {
                CreateNamedPipeW(
                    wide.as_ptr(),
                    PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
                    PIPE_REJECT_REMOTE_CLIENTS,
                    1,
                    PIPE_BUFFER_BYTES,
                    PIPE_BUFFER_BYTES,
                    0,
                    security,
                )
            })
        })?;
        const OBJECT_NAME_INFORMATION_CLASS: i32 = 1;
        let mut data = [0_usize; 128];
        let mut size = 0;
        // SAFETY: The pipe is live and valid and data is aligned and writable.
        let status = unsafe {
            NtQueryObject(
                pipe.as_raw_handle(),
                OBJECT_NAME_INFORMATION_CLASS,
                data.as_mut_ptr().cast(),
                size_of_val(&data) as u32,
                &mut size,
            )
        };
        if status < 0 {
            // SAFETY: This is the status from the completed NT call.
            return Err(io::Error::from_raw_os_error(
                unsafe { RtlNtStatusToDosError(status) } as i32,
            ));
        }
        // SAFETY: A successful object-name query wrote the header into data.
        let length = unsafe {
            (*data.as_ptr().cast::<OBJECT_NAME_INFORMATION>())
                .Name
                .Length
        };
        Ok(usize::from(length) / size_of::<u16>())
    }

    #[test]
    fn win_pipe_name_and_transfer_validators() {
        let prefix = pipe_prefix_units().unwrap();
        let available = MAX_NAME_UNITS - prefix;
        let stem = Address::fresh(Namespace::Sidecar).unwrap().to_string();
        for units in [available - 1, available, available + 1] {
            // A supplementary character counts as two UTF-16 units.
            let name = format!(
                "{stem}{}🙂",
                "n".repeat(units - 2 - (stem.len() - LOCAL_PIPE_PREFIX.len()))
            );
            let result = wide_name(&name);
            println!(
                "pipe name {} full UTF-16 units, prefix {prefix}: expected valid={}, observed valid={}",
                prefix + units,
                units <= available,
                result.is_ok()
            );
            if units <= available {
                let wide = result.unwrap();
                assert_eq!(wide.len(), LOCAL_PIPE_PREFIX.len() + units + 1);
                assert_eq!(wide.last(), Some(&0));
            } else {
                assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidInput);
            }
            println!(
                "CreateNamedPipeW name {} UTF-16 units, native name units or error {:?}",
                name.encode_utf16().count(),
                probe_name(&name),
            );
        }
        let formerly_assumed_limit = format!("{stem}{}", "n".repeat(257 - stem.len()));
        println!(
            "CreateNamedPipeW name 257 UTF-16 units, native name units or error {:?}",
            probe_name(&formerly_assumed_limit)
        );
        let limit = u32::MAX as usize;
        for (size, expected) in [
            (0, 0),
            (1, 1),
            (limit - 1, u32::MAX - 1),
            (limit, u32::MAX),
            (limit + 1, u32::MAX),
        ] {
            let observed = transfer_size(size);
            println!(
                "overlapped request {size} bytes: expected submit {expected}, observed {observed}"
            );
            assert_eq!(observed, expected);
        }
    }

    // Signal cancellation only after the actual operation reports PENDING.
    // The pinned buffers and event must stay live until the drain completes.
    #[allow(unsafe_code)]
    fn cancel_pending(
        label: &str,
        pipe: BorrowedHandle<'_>,
        start: impl FnOnce(*mut OVERLAPPED) -> i32,
    ) {
        let cancel = Cancellation::new().unwrap();
        let mut pending = false;
        let mut signal = Ok(());
        let result = overlapped(pipe, end(), Some(&cancel), |op| {
            let result = start(op);
            if result == 0
                && io::Error::last_os_error().raw_os_error() == Some(ERROR_IO_PENDING as i32)
            {
                pending = true;
                signal = cancel.cancel();
                // SAFETY: Preserve the status reported by the starting call.
                unsafe { SetLastError(ERROR_IO_PENDING) };
            }
            result
        });
        signal.unwrap();
        println!(
            "{label}: expected pending then interrupted, observed pending={pending} {result:?}"
        );
        assert!(pending);
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::Interrupted);
    }

    #[allow(unsafe_code)]
    #[test]
    fn win_pipe_cancel_pending_accept_and_read() {
        let address = Address::fresh(Namespace::Sidecar).unwrap();
        let server = create_instance(address, true).unwrap();
        let raw = server.as_raw_handle();
        // SAFETY: Each operation below uses the dedicated OVERLAPPED from the
        // harness and borrows all buffers until it drains completion.
        for attempt in 1..=2 {
            cancel_pending(
                &format!("accept {attempt} with no connecting client"),
                server.as_handle(),
                |op| unsafe { ConnectNamedPipe(raw, op) },
            );
            relisten(server.as_handle()).unwrap();
        }

        let client = open_client(address).unwrap();
        assert_eq!(
            open_client(address).unwrap_err().raw_os_error(),
            Some(windows_sys::Win32::Foundation::ERROR_PIPE_BUSY as i32)
        );
        connect(server.as_handle(), end(), None).unwrap();
        let mut first = [0];
        cancel_pending(
            "read before client writes",
            server.as_handle(),
            |op| unsafe { ReadFile(raw, first.as_mut_ptr(), 1, null_mut(), op) },
        );
        assert_eq!(write(client.as_handle(), b"r", end(), None).unwrap(), 1);
        assert_eq!(
            read(server.as_handle(), &mut first, end(), None).unwrap(),
            1
        );
        assert_eq!(first, *b"r");
    }

    #[allow(unsafe_code)]
    #[test]
    fn win_pipe_write_quota_and_pending_cancellation() {
        let address = Address::fresh(Namespace::Sidecar).unwrap();
        let probe = create_instance(address, true).unwrap();
        let quota = PipeBuffers::measure(probe.as_handle()).unwrap().outbound;
        drop(probe);

        for requested in [
            quota.checked_sub(1).unwrap(),
            quota,
            quota.checked_add(1).unwrap(),
        ] {
            let server = create_instance(address, true).unwrap();
            let client = open_client(address).unwrap();
            connect(server.as_handle(), end(), None).unwrap();
            let bytes = vec![0; requested as usize];
            if requested <= quota {
                let observed = write(server.as_handle(), &bytes, end(), None).unwrap();
                println!(
                    "write {requested} bytes with {quota} bytes of native output quota: expected immediate transfer, observed {observed}"
                );
                assert_eq!(observed, requested as usize);
            } else {
                println!(
                    "write {requested} bytes with {quota} bytes of native output quota: expected pending"
                );
                cancel_pending(
                    "write while client does not read",
                    server.as_handle(),
                    |op| unsafe {
                        WriteFile(
                            server.as_raw_handle(),
                            bytes.as_ptr(),
                            requested,
                            null_mut(),
                            op,
                        )
                    },
                );
            }
            drop(client);
        }
    }

    #[test]
    fn win_pipe_async_blocked_write_retires_before_credit_return() {
        use super::super::capacity::current_process_usage;
        use std::{sync::mpsc, task::Waker};

        struct Credit(mpsc::Sender<io::Result<u32>>);
        impl Drop for Credit {
            fn drop(&mut self) {
                let _ = self
                    .0
                    .send(current_process_usage().map(|usage| usage.handles));
            }
        }

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .build()
            .unwrap();
        let address = Address::fresh(Namespace::Sidecar).unwrap();
        for close_peer in [false, true] {
            let server = create_instance(address, true).unwrap();
            let mut client = Some(open_client(address).unwrap());
            connect(server.as_handle(), end(), None).unwrap();
            let peer = PeerProcess::capture(server.as_handle(), End::Client, None).unwrap();
            let quota = PipeBuffers::measure(server.as_handle()).unwrap().outbound as usize;
            let (send, receive) = mpsc::channel();
            // Exercise a single native operation over quota, as in the sync
            // fixture. The production adapter chunks to the measured quota.
            let mut stream =
                ApiStream::new(server, peer, (None, Credit(send)), None, (1, quota + 1)).unwrap();
            let mut live_handles = current_process_usage().unwrap().handles;
            runtime.block_on(async {
                let mut cx = Context::from_waker(Waker::noop());
                let mut byte = [0];
                assert!(Pin::new(&mut stream).poll_read(&mut cx, &mut ReadBuf::new(&mut byte)).is_pending());
                let bytes = vec![0; quota + 1];
                assert!(matches!(Pin::new(&mut stream).poll_write(&mut cx, &bytes), Poll::Ready(Ok(count)) if count == bytes.len()));
                assert!(Pin::new(&mut stream).poll_shutdown(&mut cx).is_pending());
                assert!(matches!(receive.try_recv(), Err(mpsc::TryRecvError::Empty)));
                if close_peer {
                    drop(client.take());
                    live_handles = current_process_usage().unwrap().handles;
                    let deadline = end();
                    loop {
                        if let Poll::Ready(result) = Pin::new(&mut stream).poll_shutdown(&mut cx) {
                            assert!(result.is_err());
                            break;
                        }
                        assert!(Instant::now() < deadline, "failed pipe write did not retire");
                        tokio::task::yield_now().await;
                    }
                }
                drop(stream);
                tokio::task::yield_now().await;
            });
            let retired_handles = receive
                .recv_timeout(Duration::from_secs(10))
                .expect("blocked pipe I/O must retire before credit returns")
                .unwrap();
            println!(
                "peer closed={close_peer}, quota={quota}, handles before={live_handles}, at credit return={retired_handles}"
            );
            assert!(
                retired_handles <= live_handles - 2,
                "pipe and peer must be closed"
            );
            drop(client);
        }

        let server = create_instance(address, true).unwrap();
        let client = open_client(address).unwrap();
        connect(server.as_handle(), end(), None).unwrap();
        let buffers = PipeBuffers::measure(server.as_handle()).unwrap();
        println!(
            "fresh instance quotas: inbound={}, outbound={}",
            buffers.inbound, buffers.outbound
        );
        assert!(buffers.inbound > 0 && buffers.outbound > 0);
        assert_eq!(write(client.as_handle(), b"r", end(), None).unwrap(), 1);
        let mut byte = [0];
        assert_eq!(read(server.as_handle(), &mut byte, end(), None).unwrap(), 1);
        assert_eq!(byte, *b"r");
        assert_eq!(write(server.as_handle(), b"s", end(), None).unwrap(), 1);
        assert_eq!(read(client.as_handle(), &mut byte, end(), None).unwrap(), 1);
        assert_eq!(byte, *b"s");
    }

    #[test]
    fn win_pipe_api_identity_tells_a_republished_endpoint() {
        let base = std::path::PathBuf::from(
            std::env::var_os("NACRE_TEST_FILE_ROOT")
                .expect("set NACRE_TEST_FILE_ROOT to the checked local NTFS fixture root"),
        );
        let parent = Directory::open(&base).unwrap();
        let label = super::super::files::random_name("pipe-identity-").unwrap();
        let fixture_path = base.join(label.to_os_string());
        let root = parent.create_private_child(&label).unwrap();
        assert_eq!(
            api_identity(&root).unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
        let lease = Lease::acquire_writer(&root).unwrap();
        let first = ApiListener::bind().unwrap();
        first.publish(&root, &lease).unwrap();
        let observed = api_identity(&root).unwrap();
        assert_eq!(api_identity(&root).unwrap(), observed);
        // The same listener published again is a new rendezvous file.
        first.publish(&root, &lease).unwrap();
        let again = api_identity(&root).unwrap();
        assert_ne!(again, observed);
        // Another listener of the same process has its own nonce.
        let second = ApiListener::bind().unwrap();
        second.publish(&root, &lease).unwrap();
        let replaced = api_identity(&root).unwrap();
        assert_ne!(replaced, again);
        assert_ne!(replaced.nonce, again.nonce);
        assert_eq!(replaced.process, again.process);
        drop((first, second, lease, root));
        std::fs::remove_dir_all(fixture_path).unwrap();
    }

    #[test]
    fn win_pipe_rendezvous_replaced_after_open() {
        let base = std::path::PathBuf::from(
            std::env::var_os("NACRE_TEST_FILE_ROOT")
                .expect("set NACRE_TEST_FILE_ROOT to the checked local NTFS fixture root"),
        );
        let parent = Directory::open(&base).unwrap();
        let label = super::super::files::random_name("pipe-record-").unwrap();
        let fixture_path = base.join(label.to_os_string());
        let root = parent.create_private_child(&label).unwrap();
        let lease = Lease::acquire_writer(&root).unwrap();
        let listener = ApiListener::bind().unwrap();
        listener.publish(&root, &lease).unwrap();
        let name = Name::text(RENDEZVOUS_FILE).unwrap();
        let (file, record) = read_record(&root, &name, ReaderShare::Replaceable).unwrap();
        let client = open_client(listener.address()).unwrap();
        let peer =
            PeerProcess::capture(client.as_handle(), End::Server, Some(record.process)).unwrap();
        let original = confirm_record(&root, &name, file.identity(), record).unwrap();
        drop(original);
        listener.publish(&root, &lease).unwrap();
        peer.recheck(client.as_handle(), End::Server).unwrap();
        let result = confirm_record(&root, &name, file.identity(), record);
        assert!(
            matches!(result, Err(error) if error.to_string() == "API rendezvous changed during connection")
        );
        drop((file, lease, root));
        std::fs::remove_dir_all(fixture_path).unwrap();
    }

    #[test]
    fn win_pipe_rendezvous_publication_progress_and_rollback() {
        use super::super::commit::{Operation, Progress};

        let base = std::path::PathBuf::from(
            std::env::var_os("NACRE_TEST_FILE_ROOT")
                .expect("set NACRE_TEST_FILE_ROOT to the checked local NTFS fixture root"),
        );
        let parent = Directory::open(&base).unwrap();
        let label = super::super::files::random_name("private-record-").unwrap();
        let fixture_path = base.join(label.to_os_string());
        let root = parent.create_private_child(&label).unwrap();
        let lease = Lease::acquire_writer(&root).unwrap();
        let first = ApiListener::bind().unwrap();
        let second = ApiListener::bind().unwrap();
        let name = Name::text(RENDEZVOUS_FILE).unwrap();
        let cut = |expected| {
            move |observed| {
                if expected == observed {
                    Err(io::ErrorKind::Interrupted.into())
                } else {
                    Ok(())
                }
            }
        };
        let fail = first
            .publish_with(&root, &lease, &mut cut(Barrier::Before(Operation::Rename)))
            .unwrap_err();
        assert_eq!(fail.progress, Progress::Unpublished);
        assert!(!fail.recovery_required);
        assert!(root.probe(&name).unwrap().is_none());
        first.publish(&root, &lease).unwrap();
        let (old, _) = read_record(&root, &name, ReaderShare::Replaceable).unwrap();
        let fail = second
            .publish_with(&root, &lease, &mut cut(Barrier::Before(Operation::Rename)))
            .unwrap_err();
        assert_eq!(fail.progress, Progress::Unpublished);
        assert!(!fail.recovery_required);
        assert_eq!(root.probe(&name).unwrap().unwrap().identity, old.identity());
        let fail = second
            .publish_with(&root, &lease, &mut cut(Barrier::After(Operation::Rename)))
            .unwrap_err();
        assert_eq!(fail.progress, Progress::Published);
        assert!(!fail.recovery_required);
        let (new, record) = read_record(&root, &name, ReaderShare::Pinned).unwrap();
        assert_ne!(new.identity(), old.identity());
        assert_eq!(record.nonce, second.address.nonce);
        root.entries(|entry| {
            assert!(!entry.name.to_string_lossy().starts_with("stage-"));
            Ok(())
        })
        .unwrap();
        drop((new, old, lease, root));
        std::fs::remove_dir_all(fixture_path).unwrap();
    }
}
