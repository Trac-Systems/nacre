//! Windows loopback sockets and the authenticated local HTTP pipe.

use std::{
    future::{Future, poll_fn},
    io,
    net::{Ipv4Addr, SocketAddrV4},
    num::NonZeroUsize,
    os::windows::io::{BorrowedHandle, OwnedHandle},
    sync::Arc,
    task::Poll,
};

use nacre_host::{
    Budget, Request, Reservation,
    windows::{
        capacity::memory_measurement,
        files::Directory,
        lease::Lease,
        pipe::{ApiAdmission, ApiCredit, ApiListener, PendingApi, connect_api},
        process::Cancellation,
    },
};
use tokio::{
    net::{TcpListener, TcpSocket, TcpStream},
    sync::watch,
    task::{JoinSet, spawn_blocking},
    time::{Instant, sleep, timeout_at},
};

pub(in crate::local) use nacre_host::windows::pipe::ApiClient;

#[cfg(test)]
use super::LauncherIdentity;
use super::{
    ACCEPT_BACKOFF, Admission, CONNECTION_BYTES, Code, Failure, HEAD_TIMEOUT, ListenError, Peer,
    Policy, RefusalReason, Reply, TCP_BACKLOG, memory_slots, reason_reply, serve_binding,
};
#[cfg(test)]
use crate::local::auth::Invoker;
use crate::local::{grants::host_io, roots::Root};

pub(in crate::local) struct Listeners {
    tcp: TcpListener,
    pipe: ApiListener,
    root: Directory,
    tcp_addr: SocketAddrV4,
}

impl Listeners {
    pub(in crate::local) fn bind(port: u16, data: &Root) -> Result<Self, ListenError> {
        let root = data.private_directory()?;
        let tcp = TcpSocket::new_v4()?;
        tcp.bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port).into())
            .map_err(ListenError::Bind)?;
        let tcp = tcp.listen(TCP_BACKLOG)?;
        let tcp_addr = SocketAddrV4::new(Ipv4Addr::LOCALHOST, tcp.local_addr()?.port());
        let pipe = ApiListener::bind().map_err(ListenError::Bind)?;
        check_capacity(&root, &pipe).map_err(ListenError::Capacity)?;

        let lease = Lease::try_acquire_writer(&root)?
            .ok_or(io::ErrorKind::WouldBlock)
            .map_err(io::Error::from)?;
        pipe.publish(&root, &lease).map_err(io::Error::from)?;
        Ok(Self {
            tcp,
            pipe,
            root,
            tcp_addr,
        })
    }

    pub(in crate::local) fn tcp_addr(&self) -> SocketAddrV4 {
        self.tcp_addr
    }

    pub(in crate::local) async fn serve_host<P: Policy + Send + 'static>(
        self,
        admission: Arc<Admission<P>>,
        shutdown: watch::Receiver<bool>,
    ) -> io::Result<()>
    where
        P::Intent: 'static,
    {
        self.serve_with_budget(admission, shutdown, application_budget(memory_measurement))
            .await
    }

    /// The fixture daemon binds each pipe launcher to the identity it
    /// selected, as the Unix fixture does for its socket peers. The binding
    /// is chosen at accept, before the peer's first byte, so the callback
    /// sees no stream. `None` leaves the peer without launcher authority.
    #[cfg(test)]
    pub(in crate::local) async fn serve<P: Policy + Send + 'static>(
        self,
        admission: Arc<Admission<P>>,
        identify_launcher: impl Fn(&()) -> Option<LauncherIdentity>,
        shutdown: impl Future<Output = ()>,
    ) -> io::Result<()>
    where
        P::Intent: 'static,
    {
        let slots = application_budget(memory_measurement);
        self.serve_with(admission, shutdown, slots, || {
            identify_launcher(&()).map_or(PipePeer::Unbound, PipePeer::Bound)
        })
        .await
    }

    async fn serve_with_budget<P: Policy + Send + 'static>(
        self,
        admission: Arc<Admission<P>>,
        mut shutdown: watch::Receiver<bool>,
        slots: Budget,
    ) -> io::Result<()>
    where
        P::Intent: 'static,
    {
        let shutdown = async move { until_stopped(&mut shutdown).await };
        self.serve_with(admission, shutdown, slots, || PipePeer::Host)
            .await
    }

    async fn serve_with<P: Policy + Send + 'static>(
        self,
        admission: Arc<Admission<P>>,
        shutdown: impl Future<Output = ()>,
        slots: Budget,
        identify: impl Fn() -> PipePeer,
    ) -> io::Result<()>
    where
        P::Intent: 'static,
    {
        let host = self.tcp_addr().to_string();
        let origin = format!("http://{host}");
        let (stop, ending) = watch::channel(false);
        let cancel = Arc::new(Cancellation::new()?);
        let tcp = serve_tcp(self.tcp, &host, &origin, &slots, &admission, ending.clone());
        let pipe = serve_pipe(
            self.pipe,
            Arc::new(PipeAccept {
                root: self.root,
                budget: transport_budget(),
                cancel: Arc::clone(&cancel),
            }),
            &origin,
            &slots,
            &admission,
            ending,
            &identify,
        );
        tokio::pin!(tcp, pipe, shutdown);
        let (tcp_done, pipe_done, result) = tokio::select! {
            result = &mut tcp => (true, false, result),
            result = &mut pipe => (false, true, result),
            () = &mut shutdown => (false, false, Ok(())),
        };
        stop.send_replace(true);
        let cancelled = cancel.cancel();
        let tcp_result = if tcp_done { Ok(()) } else { tcp.await };
        let pipe_result = if pipe_done { Ok(()) } else { pipe.await };
        result.and(cancelled).and(tcp_result).and(pipe_result)
    }
}

async fn until_stopped(stop: &mut watch::Receiver<bool>) {
    let _ = stop.wait_for(|requested| *requested).await;
}

fn application_budget(
    measure: impl Fn() -> io::Result<nacre_host::windows::capacity::MemoryMeasurement>
    + Send
    + Sync
    + 'static,
) -> Budget {
    Budget::new_with_memory_measurement(move || {
        let sample = measure()?;
        let memory = sample
            .bytes
            .physical
            .min(sample.bytes.commit)
            .min(sample.bytes.address_space);
        let slots = match memory_slots(memory.into()) {
            Some(slots) => usize::try_from(slots)
                .ok()
                .and_then(NonZeroUsize::new)
                .ok_or(io::ErrorKind::InvalidData)?,
            // The account refuses the full-byte demand below even though its
            // worker count cannot represent zero.
            None => NonZeroUsize::MIN,
        };
        Ok((sample, slots, memory))
    })
}

fn transport_budget() -> Budget {
    Budget::new_with_memory_measurement(|| {
        let sample = memory_measurement()?;
        let memory = sample
            .bytes
            .physical
            .min(sample.bytes.commit)
            .min(sample.bytes.address_space);
        // Only a single blocking accept exists at once. The pipe releases the
        // worker claim after reserving and retains the measured byte cost.
        Ok((sample, NonZeroUsize::MIN, memory))
    })
}

#[derive(Debug)]
pub(crate) enum CapacityError {
    Measurement(io::Error),
    Handles(io::Error),
    Resource(io::ErrorKind),
}

impl CapacityError {
    pub(crate) fn code(&self) -> Code {
        match self {
            Self::Handles(error) if resource_shortage(error) => Code::LimitExceeded,
            Self::Measurement(_) | Self::Handles(_) => Code::Unavailable,
            Self::Resource(io::ErrorKind::WouldBlock) => Code::Busy,
            Self::Resource(_) => Code::LimitExceeded,
        }
    }

    /// The refusal with its specific text, as the Unix listener reports its
    /// memory, descriptor and measurement refusals.
    fn reply(&self) -> Reply {
        let reason = match self {
            Self::Handles(error) if matches!(error.raw_os_error(), Some(4 | 10024)) => {
                // ERROR_TOO_MANY_OPEN_FILES, WSAEMFILE
                Some(RefusalReason::DescriptorShortage)
            }
            Self::Handles(error) if resource_shortage(error) => Some(RefusalReason::CapacityShort),
            Self::Measurement(_) => Some(RefusalReason::MeasurementUnavailable),
            Self::Handles(_) | Self::Resource(io::ErrorKind::WouldBlock) => None,
            Self::Resource(_) => Some(RefusalReason::CapacityShort),
        };
        let code = self.code();
        reason
            .filter(|reason| reason.code() == code)
            .map_or_else(|| Reply::error(code), reason_reply)
    }
}

impl std::fmt::Display for CapacityError {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Measurement(error) => write!(out, "measure listener memory ({error})"),
            Self::Handles(error) => write!(out, "probe listener handles ({error})"),
            Self::Resource(error) => write!(out, "reserve listener capacity ({error})"),
        }
    }
}

fn check_capacity(root: &Directory, pipe: &ApiListener) -> Result<(), CapacityError> {
    let _slot = reserve_slot(&application_budget(memory_measurement))?;
    drop(TcpSocket::new_v4().map_err(CapacityError::Handles)?);
    drop(probe_handles(root.handle(), pipe.demand().handles).map_err(CapacityError::Handles)?);
    Ok(())
}

fn reserve_slot(slots: &Budget) -> Result<Reservation, CapacityError> {
    slots
        .try_reserve_with_status(&Request {
            fixed_bytes: CONNECTION_BYTES as u64,
            setup_bytes: 0,
            workers: NonZeroUsize::MIN,
            max_buffers: 0,
            bytes_per_buffer: 0,
        })
        .map_err(CapacityError::Measurement)?
        .map_err(CapacityError::Resource)
}

fn probe_handles(probe: BorrowedHandle<'_>, demand: u32) -> io::Result<Vec<OwnedHandle>> {
    probe_handles_with(demand, || probe.try_clone_to_owned())
}

fn probe_handles_with(
    demand: u32,
    mut duplicate: impl FnMut() -> io::Result<OwnedHandle>,
) -> io::Result<Vec<OwnedHandle>> {
    let mut held = Vec::new();
    held.try_reserve_exact(demand as usize)
        .map_err(|_| io::ErrorKind::OutOfMemory)?;
    for _ in 0..demand {
        held.push(duplicate()?);
    }
    Ok(held)
}

fn resource_shortage(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::OutOfMemory | io::ErrorKind::ResourceBusy
    ) || matches!(
        error.raw_os_error(),
        Some(
            4       // ERROR_TOO_MANY_OPEN_FILES
                | 8     // ERROR_NOT_ENOUGH_MEMORY
                | 14    // ERROR_OUTOFMEMORY
                | 1450  // ERROR_NO_SYSTEM_RESOURCES
                | 1451  // ERROR_NONPAGED_SYSTEM_RESOURCES
                | 1452  // ERROR_PAGED_SYSTEM_RESOURCES
                | 1453  // ERROR_WORKING_SET_QUOTA
                | 1455  // ERROR_COMMITMENT_LIMIT
                | 1816  // ERROR_NOT_ENOUGH_QUOTA
                | 10024 // WSAEMFILE
                | 10055 // WSAENOBUFS
        )
    )
}

fn retryable_socket_error(error: &io::Error) -> bool {
    resource_shortage(error)
        || matches!(
            error.kind(),
            io::ErrorKind::Interrupted
                | io::ErrorKind::WouldBlock
                | io::ErrorKind::ConnectionAborted
                | io::ErrorKind::ConnectionReset
                | io::ErrorKind::TimedOut
        )
}

fn retryable_pipe_error(error: &io::Error) -> bool {
    retryable_socket_error(error)
        || matches!(
            error.kind(),
            io::ErrorKind::PermissionDenied
                | io::ErrorKind::BrokenPipe
                | io::ErrorKind::NotConnected
                | io::ErrorKind::UnexpectedEof
        )
        || matches!(
            error.raw_os_error(),
            Some(231..=233) // ERROR_PIPE_BUSY, ERROR_NO_DATA, ERROR_PIPE_NOT_CONNECTED
        )
}

#[derive(Debug)]
enum TcpAcceptError {
    Capacity(CapacityError),
    Socket(io::Error),
}

impl From<io::Error> for TcpAcceptError {
    fn from(error: io::Error) -> Self {
        Self::Socket(error)
    }
}

async fn next_tcp(
    tcp: &TcpListener,
    slots: &Budget,
) -> Result<(TcpStream, Reservation), TcpAcceptError> {
    poll_fn(|cx| {
        let credit = reserve_slot(slots).map_err(TcpAcceptError::Capacity)?;
        // Probe a real Winsock allocation before requesting another accept.
        // Release the probe for Winsock to use that supply in the accept.
        drop(TcpSocket::new_v4()?);
        match tcp.poll_accept(cx) {
            Poll::Ready(Ok((stream, _))) => Poll::Ready(Ok((stream, credit))),
            Poll::Ready(Err(error)) => Poll::Ready(Err(error.into())),
            Poll::Pending => Poll::Pending,
        }
    })
    .await
}

async fn serve_tcp<P: Policy + Send + 'static>(
    tcp: TcpListener,
    host: &str,
    origin: &str,
    slots: &Budget,
    admission: &Arc<Admission<P>>,
    mut stop: watch::Receiver<bool>,
) -> io::Result<()>
where
    P::Intent: 'static,
{
    let host: Arc<str> = host.into();
    let origin: Arc<str> = origin.into();
    let mut connections = JoinSet::new();
    let mut retry_at = Instant::now();
    loop {
        tokio::select! {
            biased;
            () = until_stopped(&mut stop) => break,
            Some(_) = connections.join_next(), if !connections.is_empty() => {}
            accepted = async {
                tokio::time::sleep_until(retry_at).await;
                next_tcp(&tcp, slots).await
            } => match accepted {
                Ok((stream, credit)) => {
                    let admission = Arc::clone(admission);
                    let host = Arc::clone(&host);
                    let origin = Arc::clone(&origin);
                    let head_deadline = Instant::now() + HEAD_TIMEOUT;
                    connections.spawn(async move {
                        let _credit = credit;
                        let _ = serve_binding(&admission, stream, &host, Some(&origin), Ok(None), Ok(()), head_deadline).await;
                    });
                }
                Err(TcpAcceptError::Capacity(_error)) => {
                    // There is no accepted socket to carry an HTTP error.
                    // Retry the live measurement while the kernel queues peers.
                    retry_at = Instant::now() + ACCEPT_BACKOFF;
                }
                Err(TcpAcceptError::Socket(error)) if retryable_socket_error(&error) => {
                    retry_at = Instant::now() + ACCEPT_BACKOFF;
                }
                Err(TcpAcceptError::Socket(error)) => return Err(error),
            },
        }
    }
    drop(tcp);
    while connections.join_next().await.is_some() {}
    Ok(())
}

/// The launcher binding for one accepted pipe peer.
enum PipePeer {
    Host,
    #[cfg(test)]
    Bound(LauncherIdentity),
    #[cfg(test)]
    Unbound,
}

struct PipeAccept {
    root: Directory,
    budget: Budget,
    cancel: Arc<Cancellation>,
}

impl PipeAccept {
    fn accept(&self, pipe: &mut ApiListener) -> io::Result<PendingApi<ApiCredit>> {
        let demand = pipe.demand();
        let observed = probe_handles(self.root.handle(), demand.handles)?;
        let handle_credits = observed.len() as u32;
        drop(observed);
        let account = ApiAdmission::new(&self.budget, handle_credits, 0);
        pipe.accept(
            &account,
            std::time::Instant::now() + HEAD_TIMEOUT,
            Some(&self.cancel),
        )
    }
}

async fn serve_pipe<P: Policy + Send + 'static>(
    mut pipe: ApiListener,
    accept: Arc<PipeAccept>,
    origin: &str,
    slots: &Budget,
    admission: &Arc<Admission<P>>,
    mut stop: watch::Receiver<bool>,
    identify: &impl Fn() -> PipePeer,
) -> io::Result<()>
where
    P::Intent: 'static,
{
    let origin: Arc<str> = origin.into();
    let mut connections = JoinSet::new();
    'accept: loop {
        let context = Arc::clone(&accept);
        let mut accepting = spawn_blocking(move || {
            let accepted = context.accept(&mut pipe);
            (pipe, accepted)
        });
        let (listener, accepted) = loop {
            tokio::select! {
                biased;
                () = until_stopped(&mut stop) => {
                    (pipe, _) = accepting.await?;
                    break 'accept;
                }
                Some(_) = connections.join_next(), if !connections.is_empty() => {}
                result = &mut accepting => break result?,
            }
        };
        pipe = listener;
        let pending = match accepted {
            Ok(pending) => pending,
            Err(error) if retryable_pipe_error(&error) => {
                tokio::select! {
                    () = until_stopped(&mut stop) => break,
                    () = sleep(ACCEPT_BACKOFF) => continue,
                }
            }
            Err(error) => return Err(error),
        };
        let credit = reserve_slot(slots);
        let capacity = credit.as_ref().map(|_| ()).map_err(CapacityError::reply);
        let admitted = credit.is_ok();
        let identity = identify();
        let admission = Arc::clone(admission);
        let cancellation = Arc::clone(&accept.cancel);
        let origin = Arc::clone(&origin);
        let head_deadline = Instant::now() + HEAD_TIMEOUT;
        let connection = async move {
            let _credit = credit;
            let authenticated = spawn_blocking(move || {
                pending
                    .authenticate(head_deadline.into_std(), Some(&cancellation))?
                    .into_tokio()
            })
            .await;
            if let Ok(Ok(stream)) = authenticated {
                let launcher = match &identity {
                    PipePeer::Host => Peer::from_host_pipe(&stream).map(Some),
                    #[cfg(test)]
                    PipePeer::Bound(identity) => Peer::from_pipe_launcher(
                        &stream,
                        Invoker {
                            principal: &identity.principal,
                            client: identity.client,
                        },
                    )
                    .map(Some),
                    #[cfg(test)]
                    PipePeer::Unbound => Ok(None),
                }
                .map_err(Reply::error);
                let _ = serve_binding(
                    &admission,
                    stream,
                    "localhost",
                    Some(&origin),
                    launcher,
                    capacity,
                    head_deadline,
                )
                .await;
            }
        };
        if admitted {
            connections.spawn(connection);
        } else {
            // At most one resource refusal is being drained on this listener.
            // Continuing to accept here would defeat application admission.
            connection.await;
        }
    }
    drop(pipe);
    while connections.join_next().await.is_some() {}
    Ok(())
}

/// The API endpoint an approved data root publishes, as a sampler observes
/// it around each exchange with an archive daemon. It has the role of the
/// Unix socket's inode: a replaced daemon publishes a different one.
pub(in crate::local) use nacre_host::windows::pipe::ApiIdentity as SocketIdentity;

/// The endpoint `data` publishes now. Without a rendezvous no daemon serves
/// the root.
pub(in crate::local) fn socket_identity(data: &Root) -> Result<SocketIdentity, Failure> {
    let root = data
        .private_directory()
        .map_err(|error| host_io(error, Code::PermissionDenied))?;
    nacre_host::windows::pipe::api_identity(&root).map_err(|error| {
        if error.kind() == io::ErrorKind::NotFound {
            Failure::DaemonUnavailable
        } else {
            host_io(error, Code::Unavailable)
        }
    })
}

pub(in crate::local) async fn connect(data: &Root) -> Result<ApiClient, Failure> {
    let root = data
        .private_directory()
        .map_err(|error| host_io(error, Code::PermissionDenied))?;
    let deadline = Instant::now() + HEAD_TIMEOUT;
    timeout_at(deadline, async {
        loop {
            let root = root.clone();
            let connection = spawn_blocking(move || connect_api(&root)?.into_tokio())
                .await
                .map_err(|_| Failure::DaemonUnavailable)?;
            match connection {
                Ok(stream) => return Ok(stream),
                Err(error) if error.raw_os_error() == Some(231) => sleep(ACCEPT_BACKOFF).await,
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    return Err(Failure::DaemonUnavailable);
                }
                Err(error) => return Err(host_io(error, Code::Unavailable)),
            }
        }
    })
    .await
    .map_err(|_| Failure::DaemonUnavailable)?
}

#[cfg(test)]
mod tests;
