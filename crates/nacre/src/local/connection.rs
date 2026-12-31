//! Loopback and private listeners for the local HTTP binding.

use std::{fmt, io, time::Duration};

use hyper::{
    HeaderMap, Method, StatusCode, Uri,
    header::{self, HeaderName, HeaderValue},
};
#[cfg(unix)]
use std::{
    future::Future,
    net::{Ipv4Addr, SocketAddrV4},
    os::fd::AsFd,
    path::{Path, PathBuf},
    sync::Arc,
};

#[cfg(unix)]
use nacre_order::node::capacity::Host;
#[cfg(unix)]
use nacre_p2p::Sidecar;
#[cfg(unix)]
use nix::{
    sys::resource::{RLIM_INFINITY, Resource, getrlimit},
    unistd::Uid,
};
#[cfg(unix)]
use rustix::fs::{self, AtFlags, FileType, Mode, Stat};
use tokio::{
    io::{
        AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt,
        BufReader, Take,
    },
    time::{Instant, timeout, timeout_at},
};

#[cfg(test)]
use super::auth::Client;
#[cfg(all(test, unix))]
use super::auth::Invoker;
use super::{
    admit::{Admission, Policy},
    auth::{Peer, decision},
    dashboard,
    http::{self, PRIVATE_HOST, Reply, Request},
    manifest::schema::{Code, JSON_BYTES},
};
#[cfg(unix)]
use super::{private, roots::Root};
use crate::failure::Failure;
#[cfg(unix)]
use crate::failure::{ListenerCapacity, with_peer_refusal};
use crate::failure::{RefusalReason, with_request_refusal};
#[cfg(unix)]
use tokio::{
    net::{TcpListener, TcpSocket, UnixListener, UnixSocket, UnixStream},
    task::JoinSet,
    time::sleep_until,
};

#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub(super) use windows::{Listeners, SocketIdentity, connect, socket_identity};

#[cfg(unix)]
const SOCKET_NAME: &str = "api.sock";
#[cfg(unix)]
const SOCKET_MODE: Mode = Mode::RUSR.union(Mode::WUSR);
const HEAD_BYTES: usize = 16 * 1024;
// Allow for a maximum request, reply and header buffers per connection.
const CONNECTION_BYTES: usize = 2 * JSON_BYTES + 4 * HEAD_BYTES;
const LISTENER_MEMORY_SHARE: u128 = 8;
// One accepted socket and up to four files. A verified hit holds the
// directory, writer and verified file. On a miss the destination check
// opens its file while the staging file is still open.
#[cfg(unix)]
const CONNECTION_DESCRIPTORS: u128 = 5;
#[cfg(unix)]
const SIDECAR_MINIMUM_DESCRIPTORS: usize =
    Sidecar::RELAUNCH_DESCRIPTORS + CONNECTION_DESCRIPTORS as usize;
const TCP_BACKLOG: u32 = 128;
const ACCEPT_BACKOFF: Duration = Duration::from_millis(100);
const HEAD_TIMEOUT: Duration = Duration::from_secs(5);
const BODY_TIMEOUT: Duration = Duration::from_secs(15);
const WRITE_TIMEOUT: Duration = Duration::from_secs(15);
const MIB: u64 = 1024 * 1024;
// Commit references omit the protected payload length. The floor covers
// opening that local material, validating the filing and persisting it.
const FILING_BASE_SECONDS: u64 = 90;
const FILING_MAX_BYTES: u64 = 2 * JSON_BYTES as u64;
const FILING_SECONDS_PER_MIB: u64 = 5;

fn filing_wait(bytes: u64) -> Duration {
    Duration::from_secs(
        FILING_BASE_SECONDS + bytes.min(FILING_MAX_BYTES).div_ceil(MIB) * FILING_SECONDS_PER_MIB,
    )
}

fn reply_head_wait(path: &str, body: &[u8]) -> (Duration, Code) {
    use super::{codec, manifest::entries::CONTROLS, objects::Reference};

    let operation = path.strip_prefix("/v1/").unwrap_or_default();
    if let Some((field, kind)) = http::work_filing(operation) {
        let Some(input) = codec::OperationCodec::new(operation)
            .and_then(|codec| codec.decode_request(body))
            .ok()
        else {
            return (HEAD_TIMEOUT, Code::Unavailable);
        };
        let bytes = |field, kind| {
            input
                .get(field)
                .and_then(|value| Reference::from_value(value, kind).ok())
                .map_or(0, Reference::bytes)
        };
        let size = bytes(field, kind).saturating_add(bytes("payload", "EditPayload"));
        return (filing_wait(size), Code::FilingUnconfirmed);
    }
    // An archive replays its retained history from genesis before it answers
    // a check, so the reply head waits as long as the sampler bounds a source.
    if operation == super::retention::CHECK {
        return (super::sampler::DEADLINE, Code::Unavailable);
    }
    if path == CONTROLS[0].path
        && let Ok(input) = codec::ControlCodec(&CONTROLS[0]).decode_request(body)
        && let Some(codec::Value::Array(scope)) = input.get("operations")
        && scope
            .iter()
            .filter_map(codec::Value::as_str)
            .any(|operation| http::work_filing(operation).is_some())
    {
        // A separate CLI or MCP launch can attach while a filing holding
        // admission is finishing. This control has not yet sent a filing.
        return (filing_wait(FILING_MAX_BYTES), Code::Unavailable);
    }
    (HEAD_TIMEOUT, Code::Unavailable)
}

fn reply_read_error(error: io::Error, timeout_code: Code) -> Failure {
    if timeout_code == Code::FilingUnconfirmed
        && matches!(
            error.kind(),
            io::ErrorKind::UnexpectedEof
                | io::ErrorKind::ConnectionReset
                | io::ErrorKind::ConnectionAborted
        )
    {
        return timeout_code.into();
    }
    super::grants::host_io(error, Code::Internal)
}

fn memory_slots(memory: u128) -> Option<u128> {
    let slot = CONNECTION_BYTES as u128;
    (memory >= slot).then(|| (memory / LISTENER_MEMORY_SHARE / slot).max(1))
}

#[cfg(unix)]
fn connection_limit(
    memory: Option<u128>,
    descriptors: Option<u128>,
) -> Result<usize, ListenerCapacity> {
    let memory = memory.ok_or(ListenerCapacity::UnknownMemory)?;
    let by_memory = memory_slots(memory).ok_or(ListenerCapacity::ShortMemory)?;
    let descriptors = descriptors.ok_or(ListenerCapacity::UnknownDescriptors)?;
    let by_descriptors = descriptors / CONNECTION_DESCRIPTORS;
    if by_descriptors == 0 {
        return Err(ListenerCapacity::ShortDescriptors);
    }
    usize::try_from(by_memory.min(by_descriptors)).map_err(|_| ListenerCapacity::UnknownDescriptors)
}

#[cfg(unix)]
pub(super) fn sidecar_listener_allowance(baseline: Option<u128>) -> Result<u128, ListenerCapacity> {
    let baseline = baseline.ok_or(ListenerCapacity::UnknownDescriptors)?;
    let allowance = baseline.saturating_sub(Sidecar::RELAUNCH_DESCRIPTORS as u128);
    if allowance < CONNECTION_DESCRIPTORS {
        return Err(ListenerCapacity::ShortDescriptors);
    }
    Ok(allowance)
}

#[cfg(unix)]
pub(super) fn available_descriptors(probe: impl AsFd) -> Result<u128, ListenerCapacity> {
    let memory = listener_memory::<SIDECAR_MINIMUM_DESCRIPTORS>(&probe)?;
    descriptor_headroom(memory, probe)
}

#[cfg(unix)]
pub(super) fn host_connection_limit(
    probe: impl AsFd,
    allowance: Option<u128>,
) -> Result<usize, ListenerCapacity> {
    let memory = listener_memory::<{ CONNECTION_DESCRIPTORS as usize }>(&probe)?;
    measured_connection_limit(Some(memory), probe, allowance)
}

#[cfg(unix)]
fn listener_memory<const MINIMUM: usize>(probe: impl AsFd) -> Result<u128, ListenerCapacity> {
    // Check enough descriptors for the requested work before measuring memory
    // or allocating space for an inventory. Release them before sampling.
    {
        let mut held = [const { None }; MINIMUM];
        for fd in &mut held {
            *fd = Some(
                rustix::io::fcntl_dupfd_cloexec(&probe, 0)
                    .map_err(|error| ListenerCapacity::DescriptorIo(error.into()))?,
            );
        }
    }
    listener_memory_sample(Host::sample_memory())
}

#[cfg(unix)]
fn listener_memory_sample(sample: io::Result<Option<u128>>) -> Result<u128, ListenerCapacity> {
    match sample {
        Ok(Some(memory)) => Ok(memory),
        Ok(None) => Err(ListenerCapacity::UnknownMemory),
        Err(error) => Err(ListenerCapacity::MemoryIo(error)),
    }
}

#[cfg(unix)]
pub(super) fn measured_connection_limit(
    memory: Option<u128>,
    probe: impl AsFd,
    allowance: Option<u128>,
) -> Result<usize, ListenerCapacity> {
    let memory = memory.ok_or(ListenerCapacity::UnknownMemory)?;
    let free = descriptor_headroom(memory, probe)?;
    connection_limit(Some(memory), Some(free.min(allowance.unwrap_or(free))))
}

#[cfg(unix)]
fn accepted_capacity(probe: impl AsFd) -> Result<(), ListenerCapacity> {
    let memory = listener_memory_sample(Host::sample_memory())?;
    let free = descriptor_headroom(memory, probe)?;
    // The newly accepted socket already occupies one of this slot's five
    // descriptors. Other open sockets remain charged in the inventory.
    connection_limit(Some(memory), free.checked_add(1)).map(|_| ())
}

#[cfg(unix)]
fn descriptor_headroom(memory: u128, probe: impl AsFd) -> Result<u128, ListenerCapacity> {
    let (soft, _) = getrlimit(Resource::RLIMIT_NOFILE)
        .map_err(|error| ListenerCapacity::DescriptorSourceIo(error.into()))?;
    if soft == RLIM_INFINITY {
        return Err(ListenerCapacity::UnknownDescriptors);
    }
    descriptor_headroom_at(soft as u128, memory, probe)
}

#[cfg(target_os = "linux")]
fn descriptor_headroom_at(soft: u128, _: u128, _: impl AsFd) -> Result<u128, ListenerCapacity> {
    descriptor_directory_headroom(Path::new("/proc/self/fd"), soft)
}

#[cfg(all(unix, any(target_os = "linux", test)))]
fn descriptor_directory_headroom(path: &Path, soft: u128) -> Result<u128, ListenerCapacity> {
    use std::os::fd::AsRawFd;

    #[cfg(unix)]
    use rustix::fs::{Dir, OFlags};

    let io_error = |error: rustix::io::Errno| ListenerCapacity::DescriptorIo(error.into());
    let fd = fs::open(
        path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|error| ListenerCapacity::DescriptorSourceIo(error.into()))?;
    let dir = Dir::new(fd).map_err(io_error)?;
    let probe_fd = dir.fd().map_err(io_error)?.as_raw_fd() as u128;
    let mut used = 0;
    for entry in dir {
        let entry = entry.map_err(io_error)?;
        let name = entry.file_name().to_str().map_err(|error| {
            ListenerCapacity::DescriptorIo(io::Error::new(io::ErrorKind::InvalidData, error))
        })?;
        if let Ok(fd) = name.parse::<u128>()
            && fd < soft
            && fd != probe_fd
        {
            used += 1;
        }
    }
    Ok(soft.saturating_sub(used))
}

#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
fn darwin_max_files_per_process() -> Result<u128, ListenerCapacity> {
    let mut value: nix::libc::c_int = 0;
    let mut len = size_of::<nix::libc::c_int>();
    // SAFETY: The name is NUL-terminated and the output buffer is one c_int
    // whose size is passed in `len`.
    let result = unsafe {
        nix::libc::sysctlbyname(
            c"kern.maxfilesperproc".as_ptr(),
            (&raw mut value).cast(),
            &raw mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    if result != 0 {
        return Err(ListenerCapacity::DescriptorSourceIo(
            io::Error::last_os_error(),
        ));
    }
    if len != size_of::<nix::libc::c_int>() {
        return Err(ListenerCapacity::UnknownDescriptors);
    }
    u128::try_from(value).map_err(|_| ListenerCapacity::UnknownDescriptors)
}

#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
fn descriptor_headroom_at(
    mut soft: u128,
    memory: u128,
    probe: impl AsFd,
) -> Result<u128, ListenerCapacity> {
    use std::mem::MaybeUninit;

    use nix::libc::{
        PROC_PIDLISTFD_SIZE, PROC_PIDLISTFDS, PROC_PIDTBSDINFO, proc_bsdinfo, proc_fdinfo,
        proc_pidinfo,
    };

    // proc_pidinfo returns zero on failure and sets errno. Read it before
    // doing any other work. Validate the size of successful replies separately.
    let pidinfo_result = |written| {
        if written <= 0 {
            Err(ListenerCapacity::DescriptorSourceIo(
                io::Error::last_os_error(),
            ))
        } else {
            Ok(written)
        }
    };
    // Darwin enforces min(RLIMIT_NOFILE, kern.maxfilesperproc). A soft limit
    // above the kernel cap makes F_DUPFD at the cap fail with EINVAL.
    soft = soft.min(darwin_max_files_per_process()?);
    let pid =
        i32::try_from(std::process::id()).map_err(|_| ListenerCapacity::UnknownDescriptors)?;
    let mut info = MaybeUninit::<proc_bsdinfo>::uninit();
    let info_len = size_of::<proc_bsdinfo>() as i32;
    // SAFETY: The stack buffer has the size and alignment of proc_bsdinfo.
    let written = pidinfo_result(unsafe {
        proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, info.as_mut_ptr().cast(), info_len)
    })?;
    if written != info_len {
        return Err(ListenerCapacity::UnknownDescriptors);
    }
    // SAFETY: A complete proc_bsdinfo was written.
    let table = unsafe { info.assume_init() }.pbi_nfiles;
    if u128::from(table) < soft {
        // Darwin can refuse to expand a small table even below RLIMIT_NOFILE.
        // Check the first unallocated table entry using an existing descriptor.
        let first = i32::try_from(table).map_err(|_| ListenerCapacity::UnknownDescriptors)?;
        match rustix::io::fcntl_dupfd_cloexec(probe, first) {
            Ok(fd) => drop(fd),
            // The current table can still have free entries.
            Err(rustix::io::Errno::MFILE) => soft = u128::from(table),
            Err(error) => return Err(ListenerCapacity::DescriptorIo(error.into())),
        }
    }
    // Read the kernel's descriptor inventory without consuming an open
    // descriptor for the listing itself.
    // SAFETY: A null buffer with size zero requests the table's byte size.
    let size =
        pidinfo_result(unsafe { proc_pidinfo(pid, PROC_PIDLISTFDS, 0, std::ptr::null_mut(), 0) })?;
    if size % PROC_PIDLISTFD_SIZE != 0 {
        return Err(ListenerCapacity::UnknownDescriptors);
    }
    // Include a spare entry to detect a table that filled during sampling.
    let bytes = size
        .checked_add(PROC_PIDLISTFD_SIZE)
        .ok_or(ListenerCapacity::UnknownDescriptors)?;
    let entries = (bytes / PROC_PIDLISTFD_SIZE) as usize;
    #[cfg(test)]
    let (memory, entries) = tests::descriptor_inventory_budget(bytes as u128, memory, entries);
    if bytes as u128 > memory {
        return Err(ListenerCapacity::ShortMemory);
    }
    let mut list = Vec::<proc_fdinfo>::new();
    list.try_reserve_exact(entries)
        .map_err(|_| ListenerCapacity::ShortMemory)?;
    // SAFETY: The aligned vector allocation is writable for at least bytes.
    let written = pidinfo_result(unsafe {
        proc_pidinfo(pid, PROC_PIDLISTFDS, 0, list.as_mut_ptr().cast(), bytes)
    })?;
    if written >= bytes || written % PROC_PIDLISTFD_SIZE != 0 {
        return Err(ListenerCapacity::UnknownDescriptors);
    }
    // SAFETY: The reported prefix contains only initialized proc_fdinfo
    // records. Its length is within the allocated capacity.
    unsafe { list.set_len((written / PROC_PIDLISTFD_SIZE) as usize) };
    let used = list
        .iter()
        .filter(|entry| (entry.proc_fd as u128) < soft)
        .count() as u128;
    Ok(soft.saturating_sub(used))
}

#[cfg(all(unix, not(any(target_os = "macos", target_os = "linux"))))]
fn descriptor_headroom_at(_: u128, _: u128, _: impl AsFd) -> Result<u128, ListenerCapacity> {
    Err(ListenerCapacity::UnknownDescriptors)
}

#[cfg(unix)]
#[derive(Clone, Copy)]
enum AcceptSocket {
    Tcp,
    Unix,
}

#[cfg(unix)]
impl AcceptSocket {
    fn can_continue(self, error: &io::Error) -> bool {
        use rustix::io::Errno;

        if matches!(
            error.kind(),
            io::ErrorKind::ConnectionAborted
                | io::ErrorKind::ConnectionReset
                | io::ErrorKind::Interrupted
                | io::ErrorKind::WouldBlock
        ) {
            return true;
        }
        let errno = error.raw_os_error().map(Errno::from_raw_os_error);
        if errno == Some(Errno::PROTO) {
            return true;
        }
        // Linux TCP can report a pending network error from the new socket.
        // EOPNOTSUPP can also denote a non-stream listener. Only the Linux
        // TCP branch takes this exception, where we own a bound TcpListener.
        #[cfg(target_os = "linux")]
        if matches!(self, Self::Tcp) {
            return matches!(
                errno,
                Some(
                    Errno::NETDOWN
                        | Errno::NOPROTOOPT
                        | Errno::HOSTDOWN
                        | Errno::NONET
                        | Errno::HOSTUNREACH
                        | Errno::OPNOTSUPP
                        | Errno::NETUNREACH
                        | Errno::PERM
                        | Errno::SOCKTNOSUPPORT
                        | Errno::PROTONOSUPPORT
                        | Errno::TIMEDOUT
                )
            );
        }
        false
    }
}

#[cfg(unix)]
async fn accept_after<T>(
    retry_at: &mut Option<Instant>,
    socket: AcceptSocket,
    accept: impl AsyncFnOnce() -> io::Result<T>,
) -> io::Result<Option<T>> {
    use rustix::io::Errno;

    if let Some(deadline) = *retry_at {
        sleep_until(deadline).await;
        *retry_at = None;
    }
    match accept().await {
        Ok(stream) => Ok(Some(stream)),
        Err(error) => {
            let errno = error.raw_os_error().map(Errno::from_raw_os_error);
            let resource_shortage = matches!(
                errno,
                Some(Errno::MFILE | Errno::NFILE | Errno::NOBUFS | Errno::NOMEM)
            );
            #[cfg(target_os = "linux")]
            let resource_shortage = resource_shortage || errno == Some(Errno::NOSR);
            if resource_shortage {
                *retry_at = Some(Instant::now() + ACCEPT_BACKOFF);
                Ok(None)
            } else if socket.can_continue(&error) {
                Ok(None)
            } else {
                Err(error)
            }
        }
    }
}

#[derive(Debug)]
pub(crate) enum ListenError {
    Bind(io::Error),
    Setup(io::Error),
    #[cfg(windows)]
    Capacity(windows::CapacityError),
    #[cfg(unix)]
    Unverified(&'static str),
}

#[cfg(all(test, unix))]
impl ListenError {
    fn can_skip(&self, opted_in: bool) -> bool {
        opted_in
            && matches!(self, Self::Bind(error)
                if error.raw_os_error() == Some(rustix::io::Errno::PERM.raw_os_error()))
    }
}

impl fmt::Display for ListenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Bind(error) => write!(f, "socket bind failed ({error})"),
            Self::Setup(error) => write!(f, "socket setup failed ({error})"),
            #[cfg(windows)]
            Self::Capacity(error) => error.fmt(f),
            #[cfg(unix)]
            Self::Unverified(message) => f.write_str(message),
        }
    }
}

impl From<io::Error> for ListenError {
    fn from(error: io::Error) -> Self {
        Self::Setup(error)
    }
}

#[cfg(unix)]
impl From<rustix::io::Errno> for ListenError {
    fn from(error: rustix::io::Errno) -> Self {
        Self::Setup(error.into())
    }
}

/// Windows reports a refused loopback bind as WSAEACCES.
#[cfg(all(test, windows))]
impl ListenError {
    fn can_skip(&self, opted_in: bool) -> bool {
        opted_in && matches!(self, Self::Bind(error) if error.raw_os_error() == Some(10013))
    }
}

#[cfg(test)]
pub(super) fn bind_denied(error: &ListenError) -> bool {
    let skip = error
        .can_skip(std::env::var_os("NACRE_TEST_ALLOW_BIND_SKIP").as_deref() == Some("1".as_ref()));
    if skip && let ListenError::Bind(error) = error {
        eprintln!("Socket bind unavailable in this sandbox: {error}");
    }
    skip
}

/// Identity selected by the trusted daemon from the local launcher context.
#[cfg(test)]
pub(crate) struct LauncherIdentity {
    pub(crate) principal: String,
    pub(crate) client: Client,
}

#[cfg(unix)]
enum LauncherPeer {
    Host,
    #[cfg(test)]
    Bound(LauncherIdentity),
}

#[cfg(unix)]
pub(crate) struct Listeners {
    tcp: TcpListener,
    unix: UnixListener,
    socket: SocketFile,
    tcp_addr: SocketAddrV4,
    host: Arc<str>,
}

#[cfg(unix)]
impl Listeners {
    /// Bind once during daemon startup, with the data lock held.
    /// Port zero selects an available loopback port.
    pub(crate) async fn bind(
        port: u16,
        data: &Root,
        data_path: &Path,
        socket_dir: &Path,
    ) -> Result<Self, ListenError> {
        // Clients connect using the approved absolute path even when the
        // foreground writer binds relative to its pinned directory.
        std::os::unix::net::SocketAddr::from_pathname(data_path.join(SOCKET_NAME))?;
        let tcp = TcpSocket::new_v4()?;
        tcp.set_reuseaddr(true)?;
        tcp.bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port).into())
            .map_err(ListenError::Bind)?;
        let tcp = tcp.listen(TCP_BACKLOG)?;
        let port = tcp.local_addr()?.port();
        let tcp_addr = SocketAddrV4::new(Ipv4Addr::LOCALHOST, port);
        let (unix, socket) = SocketFile::bind(data, data_path, socket_dir).await?;
        Ok(Self {
            tcp,
            unix,
            socket,
            tcp_addr,
            host: tcp_addr.to_string().into(),
        })
    }

    /// Sample after the runtime has opened its long-lived resources.
    pub(super) fn connection_limit(
        &self,
        allowance: Option<u128>,
    ) -> Result<usize, ListenerCapacity> {
        host_connection_limit(&self.tcp, allowance)
    }

    pub(crate) fn tcp_addr(&self) -> SocketAddrV4 {
        self.tcp_addr
    }

    pub(crate) fn unix_path(&self) -> &Path {
        &self.socket.path
    }

    /// The callback supplies a launcher binding only for Unix peers the daemon
    /// trusts. The boundary check also requires the peer's kernel UID and bootstrap
    /// token. Scoped callers use the subject stored with their own handle.
    pub(super) async fn serve_host<P: Policy + Send + 'static>(
        self,
        connection_limit: usize,
        admission: Arc<Admission<P>>,
        mut shutdown: tokio::sync::watch::Receiver<bool>,
    ) -> io::Result<()>
    where
        P::Intent: 'static,
    {
        self.serve_with(
            connection_limit,
            admission,
            |_| Some(LauncherPeer::Host),
            async move {
                let _ = shutdown.wait_for(|requested| *requested).await;
            },
        )
        .await
    }

    #[cfg(test)]
    pub(crate) async fn serve<P: Policy + Send + 'static>(
        self,
        admission: Arc<Admission<P>>,
        identify_launcher: impl Fn(&UnixStream) -> Option<LauncherIdentity>,
        shutdown: impl Future<Output = ()>,
    ) -> io::Result<()>
    where
        P::Intent: 'static,
    {
        let connection_limit = self.connection_limit(None).map_err(|error| match error {
            ListenerCapacity::MemoryIo(error)
            | ListenerCapacity::DescriptorIo(error)
            | ListenerCapacity::DescriptorSourceIo(error) => error,
            other => io::Error::other(Failure::ListenerCapacity(other).details().2),
        })?;
        self.serve_with(
            connection_limit,
            admission,
            |stream| identify_launcher(stream).map(LauncherPeer::Bound),
            shutdown,
        )
        .await
    }

    async fn serve_with<P: Policy + Send + 'static>(
        self,
        connection_limit: usize,
        admission: Arc<Admission<P>>,
        identify_launcher: impl Fn(&UnixStream) -> Option<LauncherPeer>,
        shutdown: impl Future<Output = ()>,
    ) -> io::Result<()>
    where
        P::Intent: 'static,
    {
        let mut connections = JoinSet::new();
        let (mut tcp_retry, mut unix_retry) = (None, None);
        tokio::pin!(shutdown);
        loop {
            let accepting = connections.len() < connection_limit;
            tokio::select! {
                () = &mut shutdown => break,
                Some(_) = connections.join_next(), if !connections.is_empty() => {}
                accepted = accept_after(&mut tcp_retry, AcceptSocket::Tcp, async || {
                    #[cfg(test)]
                    tests::accept_probe(AcceptSocket::Tcp)?;
                    self.tcp.accept().await
                }), if accepting => {
                    let Some((stream, _)) = accepted? else { continue };
                    let capacity = accepted_capacity(&stream);
                    let host = Arc::clone(&self.host);
                    let admission = Arc::clone(&admission);
                    connections.spawn(async move {
                        let origin = format!("http://{host}");
                        serve_connection(&admission, stream, &host, Some(&origin), Ok(None), capacity).await;
                    });
                }
                accepted = accept_after(&mut unix_retry, AcceptSocket::Unix, async || {
                    #[cfg(test)]
                    tests::accept_probe(AcceptSocket::Unix)?;
                    self.unix.accept().await
                }), if accepting => {
                    let Some((stream, _)) = accepted? else { continue };
                    let capacity = accepted_capacity(&stream);
                    let identity = if capacity.is_ok() { identify_launcher(&stream) } else { None };
                    let host = Arc::clone(&self.host);
                    let admission = Arc::clone(&admission);
                    connections.spawn(async move {
                        let (launcher, reason) = with_peer_refusal(|| {
                            identity.as_ref().map(|identity| match identity {
                                LauncherPeer::Host => Peer::from_host_unix(&stream),
                                #[cfg(test)]
                                LauncherPeer::Bound(identity) => Peer::from_unix_launcher(&stream, Invoker {
                                    principal: &identity.principal,
                                    client: identity.client,
                                }),
                            }).transpose()
                        });
                        let launcher = launcher.map_err(|code| {
                            reason.filter(|reason| reason.code() == code)
                                .map_or_else(|| Reply::error(code), reason_reply)
                        });
                        // A launcher names the browser origin it asks a ticket for.
                        let origin = format!("http://{host}");
                        serve_connection(&admission, stream, PRIVATE_HOST, Some(&origin), launcher, capacity).await;
                    });
                }
            }
        }
        // Close both listeners, then let accepted replies finish. This includes
        // the connection that committed stop. All socket waits are bounded.
        drop(self);
        while connections.join_next().await.is_some() {}
        Ok(())
    }
}

#[cfg(unix)]
struct SocketFile {
    data: Root,
    path: PathBuf,
    stat: Stat,
}

#[cfg(unix)]
impl SocketFile {
    async fn bind(
        data: &Root,
        data_path: &Path,
        socket_dir: &Path,
    ) -> Result<(UnixListener, Self), ListenError> {
        check_socket_directory(data)?;
        check_path(data, data_path)?;
        let dir = data.launcher_dir();
        let path = socket_dir.join(SOCKET_NAME);

        // A crash can leave a node behind. Preserve anything other than an
        // owned socket confirmed to have no listener.
        match fs::statat(dir, SOCKET_NAME, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(stat) => {
                if !owned_socket(&stat) {
                    return Err(io::Error::from(io::ErrorKind::AddrInUse).into());
                }
                check_stale_socket(timeout(HEAD_TIMEOUT, UnixStream::connect(&path)).await.ok())?;
                unlink_socket(data, &stat)?;
            }
            Err(rustix::io::Errno::NOENT) => {}
            Err(error) => return Err(error.into()),
        }

        let listener = UnixSocket::new_stream()?;
        listener.bind(&path).map_err(ListenError::Bind)?;
        let stat = fs::statat(dir, SOCKET_NAME, AtFlags::SYMLINK_NOFOLLOW)?;
        if !owned_socket(&stat) {
            return Err(ListenError::Unverified(
                "expected an owned socket after bind",
            ));
        }
        let socket = Self {
            data: data.clone(),
            path: data_path.join(SOCKET_NAME),
            stat,
        };
        let listener = listener.listen(u32::MAX)?;
        socket.set_private_mode()?;
        check_path(data, data_path)?;
        let published = fs::statat(dir, SOCKET_NAME, AtFlags::SYMLINK_NOFOLLOW)?;
        if !same_inode(&stat, &published) || Mode::from_raw_mode(published.st_mode) != SOCKET_MODE {
            return Err(ListenError::Unverified(
                "published socket identity or mode changed",
            ));
        }
        Ok((listener, socket))
    }

    fn set_private_mode(&self) -> Result<(), ListenError> {
        if Mode::from_raw_mode(self.stat.st_mode) == SOCKET_MODE {
            return Ok(());
        }
        // Bind uses the process umask. Keep the socket in the checked private
        // directory until its mode is corrected. Only the owner can modify
        // entries here on kernels that lack no-follow chmod.
        check_socket_directory(&self.data)?;
        fs::chmodat(
            self.data.launcher_dir(),
            SOCKET_NAME,
            SOCKET_MODE,
            AtFlags::empty(),
        )?;
        Ok(())
    }
}

#[cfg(unix)]
impl Drop for SocketFile {
    fn drop(&mut self) {
        let _ = unlink_socket(&self.data, &self.stat);
    }
}

#[cfg(unix)]
fn check_socket_directory(data: &Root) -> Result<(), ListenError> {
    private::check_private_dir(data).map_err(|error| {
        // The private directory check supplies its own denial for an owner or
        // mode mismatch. Errors from fstat carry the kernel errno.
        if error.raw_os_error().is_none() && error.kind() == io::ErrorKind::PermissionDenied {
            ListenError::Unverified("expected an owned private socket directory")
        } else {
            ListenError::Setup(error)
        }
    })
}

/// The outcome of one connect attempt to a socket left behind, `None` when
/// it timed out. Only a refused connection shows that nothing listens
/// there; a connection, a timeout or any other error keeps it in use. The
/// replacement-network switch makes the same check before it clears an
/// endpoint.
#[cfg(unix)]
pub(super) fn check_stale_socket<S>(connection: Option<io::Result<S>>) -> io::Result<()> {
    match connection {
        Some(Err(error)) if error.kind() == io::ErrorKind::ConnectionRefused => Ok(()),
        Some(Err(error)) => Err(error),
        _ => Err(io::ErrorKind::AddrInUse.into()),
    }
}

#[cfg(unix)]
fn check_path(data: &Root, path: &Path) -> Result<(), ListenError> {
    let path = path
        .to_str()
        .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
    let opened = Root::approve_data(path)?;
    if !same_inode(
        &fs::fstat(data.launcher_dir())?,
        &fs::fstat(opened.launcher_dir())?,
    ) {
        return Err(ListenError::Unverified("socket directory identity changed"));
    }
    Ok(())
}

#[cfg(unix)]
fn owned_socket(stat: &Stat) -> bool {
    FileType::from_raw_mode(stat.st_mode) == FileType::Socket
        && stat.st_uid == Uid::effective().as_raw()
}

#[cfg(unix)]
#[derive(Clone, Copy)]
pub(super) struct SocketIdentity(Stat);

#[cfg(unix)]
impl PartialEq for SocketIdentity {
    fn eq(&self, other: &Self) -> bool {
        same_inode(&self.0, &other.0)
    }
}

#[cfg(unix)]
pub(super) fn socket_identity(data: &Root, path: &Path) -> Result<SocketIdentity, Failure> {
    private::check_private_dir(data).map_err(Failure::input_io)?;
    check_path(data, path).map_err(|error| match error {
        ListenError::Bind(error) | ListenError::Setup(error) => Failure::input_io(error),
        ListenError::Unverified(_) => Code::Unverified.into(),
    })?;
    let stat = fs::statat(data.launcher_dir(), SOCKET_NAME, AtFlags::SYMLINK_NOFOLLOW).map_err(
        |error| {
            if error == rustix::io::Errno::NOENT {
                Failure::DaemonUnavailable
            } else {
                Failure::input_io(error.into())
            }
        },
    )?;
    if !owned_socket(&stat) || Mode::from_raw_mode(stat.st_mode) != SOCKET_MODE {
        return Err(Failure::Refused(RefusalReason::HostAccessDenied));
    }
    Ok(SocketIdentity(stat))
}

#[cfg(unix)]
pub(super) async fn connect(data: &Root, path: &Path) -> Result<UnixStream, Failure> {
    let before = socket_identity(data, path)?;
    let stream = timeout(HEAD_TIMEOUT, UnixStream::connect(path.join(SOCKET_NAME)))
        .await
        .map_err(|_| Failure::DaemonUnavailable)?
        .map_err(|error| match error.kind() {
            io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused => {
                Failure::DaemonUnavailable
            }
            _ => Failure::startup_io(error, Code::Unavailable.into()),
        })?;
    let after = socket_identity(data, path).map_err(|error| match error {
        Failure::DaemonUnavailable => Code::Unavailable.into(),
        error => error,
    })?;
    let peer = stream.peer_cred().map_err(Failure::input_io)?;
    if before != after || peer.uid() != Uid::effective().as_raw() {
        return Err(Failure::Refused(RefusalReason::HostAccessDenied));
    }
    Ok(stream)
}

#[cfg(unix)]
fn same_inode(a: &Stat, b: &Stat) -> bool {
    a.st_dev == b.st_dev && a.st_ino == b.st_ino
}

#[cfg(unix)]
fn unlink_socket(data: &Root, expected: &Stat) -> Result<(), ListenError> {
    let dir = data.launcher_dir();
    let current = fs::statat(dir, SOCKET_NAME, AtFlags::SYMLINK_NOFOLLOW)?;
    if !owned_socket(&current) || !same_inode(&current, expected) {
        return Err(ListenError::Unverified(
            "socket identity changed before removal",
        ));
    }
    fs::unlinkat(dir, SOCKET_NAME, AtFlags::empty())?;
    Ok(())
}

pub(super) struct Head {
    pub(super) method: Method,
    pub(super) target: String,
    pub(super) version: String,
    pub(super) headers: HeaderMap,
}

pub(super) async fn read_head(reader: &mut (impl AsyncBufRead + Unpin)) -> io::Result<Head> {
    // Limit both the request line and headers before parsing. Read only the
    // head here so a rejected length cannot start a body read or allocation.
    let mut reader = reader.take(HEAD_BYTES as u64);
    let mut line = Vec::new();
    let invalid = io::ErrorKind::InvalidData;
    let first =
        std::str::from_utf8(read_line(&mut reader, &mut line).await?).map_err(|_| invalid)?;
    let mut parts = first.split(' ');
    let method =
        Method::from_bytes(parts.next().ok_or(invalid)?.as_bytes()).map_err(|_| invalid)?;
    let target = parts.next().ok_or(invalid)?;
    let version = parts.next().ok_or(invalid)?;
    if parts.next().is_some()
        || !target.bytes().all(|byte| byte.is_ascii_graphic())
        || target.parse::<Uri>().is_err()
        || !matches!(version, "HTTP/1.0" | "HTTP/1.1")
    {
        return Err(invalid.into());
    }

    Ok(Head {
        method,
        target: target.to_owned(),
        version: version.to_owned(),
        headers: read_headers(&mut reader, &mut line).await?,
    })
}

async fn read_headers(
    reader: &mut Take<impl AsyncBufRead + Unpin>,
    buffer: &mut Vec<u8>,
) -> io::Result<HeaderMap> {
    let mut headers = HeaderMap::new();
    loop {
        let line = read_line(reader, buffer).await?;
        if line.is_empty() {
            return Ok(headers);
        }
        if line
            .iter()
            .any(|byte| byte.is_ascii_control() && *byte != b'\t')
        {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let colon = line
            .iter()
            .position(|&byte| byte == b':')
            .ok_or(io::ErrorKind::InvalidData)?;
        let (name, value) = (&line[..colon], &line[colon + 1..]);
        let name = HeaderName::from_bytes(name).map_err(|_| io::ErrorKind::InvalidData)?;
        let value = value.trim_ascii();
        let value = HeaderValue::from_bytes(value).map_err(|_| io::ErrorKind::InvalidData)?;
        headers.append(name, value);
    }
}

/// One CRLF line within the head limit. A stream that ends before the line
/// does is a closed stream (spec 13 §4), unlike an exhausted head limit or a
/// complete line with a bare LF, which are malformed.
async fn read_line<'a>(
    reader: &mut Take<impl AsyncBufRead + Unpin>,
    line: &'a mut Vec<u8>,
) -> io::Result<&'a [u8]> {
    line.clear();
    reader.read_until(b'\n', line).await?;
    if line.last() != Some(&b'\n') {
        return Err(if reader.limit() == 0 {
            io::ErrorKind::InvalidData
        } else {
            io::ErrorKind::UnexpectedEof
        }
        .into());
    }
    line.strip_suffix(b"\r\n")
        .ok_or_else(|| io::ErrorKind::InvalidData.into())
}

#[cfg(all(test, unix))]
pub(super) async fn serve_one<P: Policy + 'static>(
    admission: &Admission<P>,
    stream: impl AsyncRead + AsyncWrite + Unpin,
    host: &str,
    launcher: Option<Peer<'_>>,
) where
    P::Intent: 'static,
{
    let origin = (host != PRIVATE_HOST).then(|| format!("http://{host}"));
    serve_connection(
        admission,
        stream,
        host,
        origin.as_deref(),
        Ok(launcher),
        Ok(()),
    )
    .await;
}

/// One in-memory connection through the Windows serving path. The test
/// supplies the peer identity the named pipe would have checked.
#[cfg(all(test, windows))]
pub(super) async fn serve_one<P: Policy + 'static>(
    admission: &Admission<P>,
    stream: impl AsyncRead + AsyncWrite + Unpin,
    host: &str,
    launcher: Option<Peer<'_>>,
) where
    P::Intent: 'static,
{
    let origin = (host != PRIVATE_HOST).then(|| format!("http://{host}"));
    let _ = serve_binding(
        admission,
        stream,
        host,
        origin.as_deref(),
        Ok(launcher),
        Ok(()),
        Instant::now() + HEAD_TIMEOUT,
    )
    .await;
}

/// The person's one-use approval of exactly this bearer request, as the host
/// console's `nacre approval approve` issues it once they type yes: the
/// launcher's own peer asks for the unsigned review with the bootstrap token,
/// and the decision binds the reviewed terms until two minutes after `now`
/// on the daemon's clock. MCP and hosted requests outside the read allowlist
/// need one (spec 16, Admission and launch). A request that the review itself
/// refuses returns that reply instead.
#[cfg(test)]
pub(super) async fn approve_once<P: Policy + 'static>(
    admission: &Admission<P>,
    config: &super::roots::Root,
    bootstrap: &str,
    request: (&str, &str, &[u8]),
    now: u64,
) -> Result<String, Reply>
where
    P::Intent: 'static,
{
    let (path, bearer, body) = request;
    #[cfg(unix)]
    let (client, server) = UnixStream::pair().unwrap();
    #[cfg(unix)]
    let peer = Peer::from_host_unix(&server).unwrap();
    #[cfg(windows)]
    let (client, server) = tokio::io::duplex(1 << 16);
    #[cfg(windows)]
    let peer = Peer::test_host();
    let review = Some(decision::Header::Review(bootstrap));
    let (reply, ()) = tokio::join!(
        exchange_with_decision(client, PRIVATE_HOST, path, bearer, body, review),
        serve_one(admission, server, PRIVATE_HOST, Some(peer)),
    );
    let reply = reply.unwrap();
    if reply.status != http::status(None) {
        return Err(reply);
    }
    let review: decision::Review = serde_json::from_slice(&reply.body).unwrap();
    let deadline = decision::expires(now).unwrap();
    Ok(decision::issue(config, review.binding().unwrap(), deadline, || Ok(now)).unwrap())
}

/// One request that carries a one-use decision in `X-Nacre-Decision`, on a
/// connection from the launcher's own peer.
#[cfg(test)]
pub(super) async fn exchange_decided<P: Policy + 'static>(
    admission: &Admission<P>,
    request: (&str, &str, &[u8]),
    decision: &str,
) -> Reply
where
    P::Intent: 'static,
{
    let (path, bearer, body) = request;
    #[cfg(unix)]
    let (client, server) = UnixStream::pair().unwrap();
    #[cfg(unix)]
    let peer = Peer::from_host_unix(&server).unwrap();
    #[cfg(windows)]
    let (client, server) = tokio::io::duplex(1 << 16);
    #[cfg(windows)]
    let peer = Peer::test_host();
    let header = Some(decision::Header::Use(decision));
    let (reply, ()) = tokio::join!(
        exchange_with_decision(client, PRIVATE_HOST, path, bearer, body, header),
        serve_one(admission, server, PRIVATE_HOST, Some(peer)),
    );
    reply.unwrap()
}

#[cfg(unix)]
async fn serve_connection<P: Policy + 'static>(
    admission: &Admission<P>,
    stream: impl AsyncRead + AsyncWrite + Unpin,
    host: &str,
    origin: Option<&str>,
    launcher: Result<Option<Peer<'_>>, Reply>,
    capacity: Result<(), ListenerCapacity>,
) where
    P::Intent: 'static,
{
    let capacity = capacity.map_err(|error| {
        let failure = Failure::ListenerCapacity(error);
        failure
            .reason()
            .map_or_else(|| Reply::error(failure.details().1), reason_reply)
    });
    let _ = serve_binding(
        admission,
        stream,
        host,
        origin,
        launcher,
        capacity,
        Instant::now() + HEAD_TIMEOUT,
    )
    .await;
}

async fn serve_binding<P: Policy + 'static>(
    admission: &Admission<P>,
    stream: impl AsyncRead + AsyncWrite + Unpin,
    host: &str,
    origin: Option<&str>,
    launcher: Result<Option<Peer<'_>>, Reply>,
    capacity: Result<(), Reply>,
    head_deadline: Instant,
) -> io::Result<()>
where
    P::Intent: 'static,
{
    let mut stream = BufReader::new(stream);
    // Malformed and incomplete requests still close silently. A classified
    // host I/O refusal is safe to send if the socket can still write.
    let answer = match read_request(
        admission,
        &mut stream,
        host,
        origin,
        launcher,
        capacity,
        head_deadline,
    )
    .await
    {
        Ok(answer) => answer,
        Err(error) => Failure::classify_io(&error)
            .and_then(|failure| failure.reason())
            .map(|reason| reason_reply(reason).into()),
    };
    if let Some(answer) = answer {
        timeout(WRITE_TIMEOUT, async {
            match &answer {
                Answer::Json(reply) => write_reply(&mut stream, reply).await,
                Answer::Asset(asset) => write_asset(&mut stream, asset).await,
            }
        })
        .await
        .map_err(|_| io::ErrorKind::TimedOut)??;
    }
    Ok(())
}

/// JSON answers the local binding. The dashboard's own files are the only
/// other thing the TCP listener sends.
enum Answer {
    Json(Reply),
    Asset(dashboard::Served),
}

impl From<Reply> for Answer {
    fn from(reply: Reply) -> Self {
        Self::Json(reply)
    }
}

async fn read_request<P: Policy + 'static>(
    admission: &Admission<P>,
    stream: &mut (impl AsyncBufRead + Unpin),
    host: &str,
    origin: Option<&str>,
    launcher: Result<Option<Peer<'_>>, Reply>,
    capacity: Result<(), Reply>,
    head_deadline: Instant,
) -> io::Result<Option<Answer>>
where
    P::Intent: 'static,
{
    let Ok(head) = timeout_at(head_deadline, read_head(stream)).await else {
        return Ok(None);
    };
    let head = head?;
    if host != PRIVATE_HOST
        && capacity.is_ok()
        && let Some(asset) = dashboard::serve(
            &head.method,
            &head.version,
            &head.target,
            &head.headers,
            host,
        )
    {
        return Ok(Some(Answer::Asset(asset)));
    }
    let request = match Request::validate_with_origin(
        &head.method,
        &head.version,
        &head.target,
        &head.headers,
        host,
        origin,
    ) {
        Ok(request) => request,
        Err(code) => return Ok(Some(Reply::error(code).into())),
    };
    if let Err(reply) = capacity {
        // The client writes before reading its reply. Drain the validated
        // length through the existing buffer so it can receive the refusal.
        let length = request.length as u64;
        let mut body = (&mut *stream).take(length);
        let mut sink = tokio::io::sink();
        let Ok(drained) = timeout(BODY_TIMEOUT, tokio::io::copy_buf(&mut body, &mut sink)).await
        else {
            return Ok(None);
        };
        if drained? != length {
            return Ok(None);
        }
        return Ok(Some(reply.into()));
    }
    let mut body = Vec::new();
    if body.try_reserve_exact(request.length).is_err() {
        return Ok(Some(reason_reply(RefusalReason::CapacityShort).into()));
    }
    body.resize(request.length, 0);
    let Ok(read) = timeout(BODY_TIMEOUT, stream.read_exact(&mut body)).await else {
        return Ok(None);
    };
    read?;
    let launcher = match launcher {
        Ok(launcher) => launcher,
        Err(reply) => return Ok(Some(reply.into())),
    };
    if let Some(operation) = request.path.strip_prefix("/v1/") {
        super::contributor::settle(admission, operation).await;
    }
    let reply = dispatch_request(request, admission, launcher, &body);
    Ok(Some(reply.into()))
}

pub(super) fn reason_reply(reason: RefusalReason) -> Reply {
    let code = reason.code();
    Reply {
        status: http::status(Some(code)),
        body: super::codec::encode_error_with_text(code, None, reason.text())
            .expect("fixed interface error envelope"),
        header: None,
    }
}

fn dispatch_request<P: Policy + 'static>(
    request: Request<'_>,
    admission: &Admission<P>,
    launcher: Option<Peer<'_>>,
    body: &[u8],
) -> Reply
where
    P::Intent: 'static,
{
    let (reply, reason) = with_request_refusal(|| request.dispatch(admission, launcher, body));
    let Some(reason) = reason else {
        return reply;
    };
    let code = reason.code();
    // Several codes share an HTTP status. Check the actual code and
    // preserve any reply with its own deadline or checked diagnostic.
    if reply.status == http::status(Some(code)) && reply.body == Reply::error(code).body {
        reason_reply(reason)
    } else {
        reply
    }
}

async fn write_reply(stream: &mut (impl AsyncWrite + Unpin), reply: &Reply) -> io::Result<()> {
    let extra = match &reply.header {
        Some((name, value)) => format!("{name}: {value}\r\n"),
        None => String::new(),
    };
    let head = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n{extra}\r\n",
        reply.status.as_u16(),
        reply.status.canonical_reason().unwrap_or(""),
        http::JSON,
        reply.body.len(),
    );
    stream.write_all(head.as_bytes()).await?;
    stream.write_all(&reply.body).await?;
    stream.shutdown().await
}

async fn write_asset(
    stream: &mut (impl AsyncWrite + Unpin),
    asset: &dashboard::Served,
) -> io::Result<()> {
    stream.write_all(asset.head().as_bytes()).await?;
    stream.write_all(asset.body()).await?;
    stream.shutdown().await
}

/// One local POST on an already authenticated Unix peer connection.
#[cfg(unix)]
pub(super) async fn exchange(
    stream: UnixStream,
    path: &str,
    bearer: &str,
    body: &[u8],
) -> Result<Reply, Failure> {
    exchange_at(stream, PRIVATE_HOST, path, bearer, body).await
}

#[cfg(windows)]
pub(super) async fn exchange(
    stream: windows::ApiClient,
    path: &str,
    bearer: &str,
    body: &[u8],
) -> Result<Reply, Failure> {
    exchange_at(stream, PRIVATE_HOST, path, bearer, body).await
}

pub(super) async fn exchange_at(
    stream: impl AsyncRead + AsyncWrite + Unpin,
    host: &str,
    path: &str,
    bearer: &str,
    body: &[u8],
) -> Result<Reply, Failure> {
    exchange_with_decision(stream, host, path, bearer, body, None).await
}

pub(super) async fn exchange_with_decision(
    mut stream: impl AsyncRead + AsyncWrite + Unpin,
    host: &str,
    path: &str,
    bearer: &str,
    body: &[u8],
    decision: Option<decision::Header<'_>>,
) -> Result<Reply, Failure> {
    super::codec::check_size(body.len()).map_err(Failure::Interface)?;
    super::grants::fingerprint(bearer).map_err(Failure::Interface)?;
    let approval_header = match decision {
        Some(decision) => {
            let (name, value) = decision.wire();
            HeaderValue::from_str(value).map_err(|_| Code::InvalidArgument)?;
            format!("{name}: {value}\r\n")
        }
        None => String::new(),
    };
    let head = format!(
        "POST {path} HTTP/1.1\r\nHost: {host}\r\nContent-Type: {}\r\nAccept: {}\r\nContent-Length: {}\r\nAuthorization: Bearer {bearer}\r\n{approval_header}Connection: close\r\n\r\n",
        http::JSON,
        http::JSON,
        body.len(),
    );
    timeout(WRITE_TIMEOUT, async {
        stream.write_all(head.as_bytes()).await?;
        stream.write_all(body).await
    })
    .await
    .map_err(|_| Failure::Interface(Code::Unavailable))?
    .map_err(|error| {
        let fallback = match error.kind() {
            io::ErrorKind::BrokenPipe
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::NotConnected => Failure::DaemonUnavailable,
            _ => Code::Unavailable.into(),
        };
        #[cfg(unix)]
        return Failure::startup_io(error, fallback);
        #[cfg(windows)]
        return if matches!(fallback, Failure::DaemonUnavailable) {
            fallback
        } else {
            super::grants::host_io(error, Code::Unavailable)
        };
    })?;

    let mut stream = BufReader::new(stream);
    let (head_wait, timeout_code) = reply_head_wait(path, body);
    let (status, headers) = timeout(head_wait, async {
        let mut reader = (&mut stream).take(HEAD_BYTES as u64);
        let mut buffer = Vec::new();
        let line = read_line(&mut reader, &mut buffer).await?;
        let code = line
            .strip_prefix(b"HTTP/1.1 ")
            .and_then(|line| line.split(|&b| b == b' ').next())
            .ok_or(io::ErrorKind::InvalidData)?;
        let status = StatusCode::from_bytes(code).map_err(|_| io::ErrorKind::InvalidData)?;
        Ok::<_, io::Error>((status, read_headers(&mut reader, &mut buffer).await?))
    })
    .await
    .map_err(|_| Failure::Interface(timeout_code))?
    .map_err(|error| reply_read_error(error, timeout_code))?;

    if status.is_informational()
        || status.is_redirection()
        || http::single(&headers, header::CONTENT_TYPE) != Some(http::JSON.as_bytes())
        || http::single(&headers, header::CACHE_CONTROL) != Some(b"no-store")
        || [
            header::TRANSFER_ENCODING,
            header::CONTENT_ENCODING,
            header::SET_COOKIE,
            header::LOCATION,
        ]
        .iter()
        .any(|name| headers.contains_key(name))
    {
        return Err(Failure::Interface(Code::Internal));
    }
    let length = http::json_length(&headers).map_err(|code| {
        Failure::Interface(if code == Code::TooLarge {
            code
        } else {
            Code::Internal
        })
    })?;
    let mut body = Vec::new();
    body.try_reserve_exact(length).map_err(|_| {
        #[cfg(unix)]
        return Failure::CapacityShort;
        #[cfg(windows)]
        return Failure::Interface(Code::LimitExceeded);
    })?;
    body.resize(length, 0);
    timeout(BODY_TIMEOUT, stream.read_exact(&mut body))
        .await
        .map_err(|_| Failure::Interface(timeout_code))?
        .map_err(|error| reply_read_error(error, timeout_code))?;
    Ok(Reply {
        status,
        body,
        header: None,
    })
}

#[cfg(all(test, unix))]
pub(super) mod tests;
