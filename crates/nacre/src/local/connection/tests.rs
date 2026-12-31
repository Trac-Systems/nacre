#[cfg(target_os = "macos")]
use std::cell::Cell;
use std::{fs, os::unix::fs::PermissionsExt, process::Command, sync::atomic::Ordering};

use tokio::{io::duplex, net::TcpStream, sync::oneshot};

use super::*;
use crate::local::{
    admit::{
        Hosting,
        tests::{Fixture, TestPolicy},
    },
    auth::Auth,
    codec::{Value, decode_document},
    manifest::{
        entries::LOCAL_ENTRIES,
        schema::{JSON_BYTES, RESPONSE_ENVELOPE},
    },
};

const ATTACH: &str = "/v1/auth/attach";
const REVOKE: &str = "/v1/auth/revoke";
const STOP: &str = "/v1/node/stop";
const OTHER: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
const PRIVATE_INPUT: &str = "private-input-for-c15";
const PRIVATE_TARGET: &str = "private-target-for-c15";
const ATTACH_BODY: &str = r#"{"principal":"operator","client":"cli","network":7,"fork":42,"operations":["node/stop","wallet/submit"],"seconds":1}"#;
const READ_BODY: &str = r#"{"principal":"operator","client":"cli","network":7,"fork":42,"operations":["node/logs"],"seconds":1}"#;

#[tokio::test]
async fn listener_rejects_an_unrepresentable_client_address() {
    let tree = super::super::roots::tests::TestTree::new();
    let data = tree.0.join("long".repeat(36));
    fs::create_dir(&data).unwrap();
    fs::set_permissions(&data, fs::Permissions::from_mode(0o700)).unwrap();
    let root = Root::approve_data(data.to_str().unwrap()).unwrap();
    let result = Listeners::bind(0, &root, &data, Path::new(".")).await;
    assert!(matches!(
        result,
        Err(ListenError::Setup(error)) if error.kind() == io::ErrorKind::InvalidInput
    ));
}

#[derive(Clone, Copy)]
enum Transport {
    Tcp,
    Unix,
}

struct Rig {
    admission: Arc<Admission<TestPolicy>>,
    fixture: Fixture,
    bootstrap: String,
    bound: Option<Bound>,
}

struct Bound {
    tcp: SocketAddrV4,
    unix: PathBuf,
}

impl Rig {
    fn new() -> Self {
        let fixture = Fixture::new();
        let admission = Arc::new(fixture.start(TestPolicy::new(32), Hosting::Standalone));
        let bootstrap = Auth::read_bootstrap(&fixture.data).unwrap();
        Self {
            fixture,
            admission,
            bootstrap,
            bound: None,
        }
    }

    fn host(&self, transport: Transport) -> String {
        match transport {
            Transport::Tcp => self
                .bound
                .as_ref()
                .map_or_else(|| "127.0.0.1:49157".into(), |bound| bound.tcp.to_string()),
            Transport::Unix => "localhost".into(),
        }
    }

    async fn exchange(&self, transport: Transport, wire: &[u8]) -> Vec<u8> {
        match (transport, &self.bound) {
            (Transport::Tcp, Some(bound)) => {
                exchange(TcpStream::connect(bound.tcp).await.unwrap(), wire).await
            }
            (Transport::Unix, Some(bound)) => {
                exchange(UnixStream::connect(&bound.unix).await.unwrap(), wire).await
            }
            (Transport::Tcp, None) => {
                let (client, server) = duplex(4096);
                let host = self.host(transport);
                tokio::join!(
                    exchange(client, wire),
                    serve_one(&self.admission, server, &host, None),
                )
                .0
            }
            (Transport::Unix, None) => {
                let (client, server) = UnixStream::pair().unwrap();
                let identity = launcher();
                let peer = Peer::from_unix_launcher(
                    &server,
                    Invoker {
                        principal: &identity.principal,
                        client: identity.client,
                    },
                )
                .unwrap();
                tokio::join!(
                    exchange(client, wire),
                    serve_one(&self.admission, server, "localhost", Some(peer)),
                )
                .0
            }
        }
    }

    async fn request(&self, transport: Transport, path: &str, bearer: &str, body: &str) -> Vec<u8> {
        let host = self.host(transport);
        self.exchange(transport, &post(path, &host, bearer, body))
            .await
    }

    async fn attach(&self, body: &str) -> (String, String) {
        let bytes = self
            .request(Transport::Unix, ATTACH, &self.bootstrap, body)
            .await;
        let reply = response(&bytes, 200);
        let data = reply.get("data").unwrap();
        assert_eq!(data.get("expires_ms").and_then(Value::as_str), Some("2000"));
        let field = |name| data.get(name).and_then(Value::as_str).unwrap().to_owned();
        (field("id"), field("handle"))
    }

    fn starts(&self) -> u32 {
        self.admission
            .update(|_, policy| policy.local_starts)
            .unwrap()
    }
}

fn launcher() -> LauncherIdentity {
    LauncherIdentity {
        principal: "operator".into(),
        client: Client::Cli,
    }
}

async fn exchange(mut stream: impl AsyncRead + AsyncWrite + Unpin, wire: &[u8]) -> Vec<u8> {
    timeout(Duration::from_secs(8), async {
        allow_peer_close(stream.write_all(wire).await);
        allow_peer_close(stream.shutdown().await);
        let mut received = Vec::new();
        allow_peer_close(stream.read_to_end(&mut received).await);
        received
    })
    .await
    .unwrap()
}

fn allow_peer_close<T>(result: io::Result<T>) {
    if let Err(error) = result {
        assert!(
            matches!(
                error.kind(),
                io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionReset
            ),
            "{error}"
        );
    }
}

fn post(path: &str, host: &str, bearer: &str, body: &str) -> Vec<u8> {
    format!(
        "POST {path} HTTP/1.1\r\nHost: {host}\r\nAccept: application/json\r\nContent-Type: application/json\r\nContent-Length: {}\r\nAuthorization: Bearer {bearer}\r\n\r\n{body}",
        body.len()
    ).into_bytes()
}

#[track_caller]
fn response(wire: &[u8], status: u16) -> Value {
    let wire = std::str::from_utf8(wire).unwrap();
    let (head, body) = wire.split_once("\r\n\r\n").expect("HTTP reply");
    assert!(
        head.starts_with(&format!("HTTP/1.1 {status} ")),
        "expected status {status}, received {head}"
    );
    assert!(head.contains("\r\nContent-Type: application/json\r\n"));
    assert!(head.contains("\r\nCache-Control: no-store\r\n"));
    assert!(head.contains("\r\nConnection: close"));
    assert!(head.contains(&format!("\r\nContent-Length: {}\r\n", body.len())));
    assert!(!head.to_ascii_lowercase().contains("\r\nlocation:"));
    assert!(
        !head
            .to_ascii_lowercase()
            .contains("\r\naccess-control-allow-origin:")
    );
    let (success, failure) = RESPONSE_ENVELOPE.split_once(" or ").unwrap();
    let shape = if status == 200 {
        success.replace("Result", "JSON")
    } else {
        failure.into()
    };
    let value = decode_document(body.as_bytes(), &shape).unwrap();
    assert_eq!(
        value.get("ok").and_then(Value::as_bool),
        Some(status == 200)
    );
    value
}

#[track_caller]
fn error(wire: &[u8], status: u16, expected: Code, redacted: &[&str]) {
    let reply = response(wire, status);
    assert_eq!(
        reply
            .get("error")
            .and_then(|value| value.get("code"))
            .and_then(Value::as_str),
        Some(expected.as_str()),
    );
    let wire = std::str::from_utf8(wire).unwrap();
    for secret in redacted {
        assert!(!wire.contains(secret), "reply contained private data");
    }
}

async fn framing(rig: &Rig, transport: Transport, handle: &str) {
    let host = rig.host(transport);
    let valid = String::from_utf8(post(STOP, &host, handle, "{}")).unwrap();
    let (head, _) = valid.split_once("\r\n\r\n").unwrap();
    let before = rig.starts();
    let other_host = match transport {
        Transport::Tcp => "127.0.0.1:0",
        Transport::Unix => "localhost:0",
    };
    for bad in [
        valid.replace(&format!("Host: {host}"), &format!("Host: {other_host}")),
        valid.replace(&format!("Host: {host}"), "Host: nacre.invalid"),
        valid.replace(&format!("Host: {host}\r\n"), ""),
        valid.replace(
            &format!("Host: {host}"),
            &format!("Host: {host}\r\nHost: {host}"),
        ),
        valid.replace("Accept: application/json\r\n", ""),
        valid.replace("Content-Type: application/json\r\n", ""),
        valid.replace("Accept: application/json", "Accept: */*"),
        valid.replace(
            "Content-Type: application/json",
            "Content-Type: application/json; charset=utf-8",
        ),
        valid.replace(
            "Content-Type: application/json",
            "Content-Type: application/json\r\nContent-Type: application/json",
        ),
        format!("{head}\r\nCookie: nacre_session=private-cookie\r\n\r\n{{}}"),
        format!("{head}\r\nOrigin: http://{host}\r\n\r\n{{}}"),
        format!("{head}\r\nContent-Encoding: identity\r\n\r\n{{}}"),
        format!("{head}\r\nExpect: 100-continue\r\n\r\n"),
        format!("{head}\r\nUpgrade: websocket\r\n\r\n{{}}"),
        valid.replace(STOP, &format!("{STOP}?to={PRIVATE_TARGET}")),
        valid.replace(STOP, &format!("{STOP}#{PRIVATE_TARGET}")),
        valid.replace(STOP, &format!("http://{host}{STOP}")),
        valid.replace(STOP, &format!("//{PRIVATE_TARGET}{STOP}")),
        valid.replace("POST ", "GET "),
        valid.replace("HTTP/1.1", "HTTP/1.0"),
        valid.replace(
            "Content-Length: 2",
            "Content-Length: 2\r\ncontent-length: 2",
        ),
        valid.replace(
            "Content-Length: 2",
            "Content-Length: 2\r\nContent-Length: 3",
        ),
        valid.replace("Content-Length: 2", "Content-Length: 2, 2"),
        valid.replace("Content-Length: 2", "Content-Length: +2"),
        valid.replace("Content-Length: 2\r\n", ""),
    ] {
        error(
            &rig.exchange(transport, bad.as_bytes()).await,
            400,
            Code::InvalidArgument,
            &[handle, PRIVATE_TARGET, "private-cookie"],
        );
    }

    for length in [(JSON_BYTES + 1).to_string(), "9".repeat(80)] {
        let oversized = format!(
            "{}\r\n\r\n",
            head.replace("Content-Length: 2", &format!("Content-Length: {length}"))
        );
        error(
            &rig.exchange(transport, oversized.as_bytes()).await,
            413,
            Code::TooLarge,
            &[handle],
        );
    }

    for malformed in [
        valid.replace(" HTTP/1.1", "  HTTP/1.1"),
        valid.replace("HTTP/1.1", "HTTP/2.0"),
        valid.replace("\r\n", "\n"),
        valid.replace("Accept:", "Accept :"),
        valid.replace("Accept:", "\tAccept:"),
        valid.replace("Accept: ", "Accept: \r"),
        format!("{head}\r\nX-Long: {}\r\n\r\n{{}}", "a".repeat(HEAD_BYTES)),
        format!("{head}\r\n\r\n{{"),
        format!("{head}\r\n"),
    ] {
        assert!(
            rig.exchange(transport, malformed.as_bytes())
                .await
                .is_empty()
        );
    }
    assert_eq!(rig.starts(), before, "rejected framing started an effect");
}

fn valid_request_headers() -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(header::HOST, HeaderValue::from_static("localhost"));
    headers.insert(header::ACCEPT, HeaderValue::from_static(http::JSON));
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(http::JSON));
    headers.insert(header::CONTENT_LENGTH, HeaderValue::from_static("2"));
    headers.insert(
        header::AUTHORIZATION,
        HeaderValue::from_str(&format!("Bearer {OTHER}")).unwrap(),
    );
    headers
}

#[test]
fn request_framing_rejects_transfer_encoding_even_with_a_valid_content_length() {
    let mut headers = valid_request_headers();
    let validate = |headers: &HeaderMap| {
        Request::validate(&Method::POST, "HTTP/1.1", STOP, headers, "localhost")
            .map(|request| request.length)
    };
    assert_eq!(validate(&headers), Ok(2));
    let conditions = ["chunked", "identity"].map(|encoding| {
        headers.insert(
            header::TRANSFER_ENCODING,
            HeaderValue::from_static(encoding),
        );
        validate(&headers)
    });
    assert_eq!(conditions, [Err(Code::InvalidArgument); 2]);
}

#[test]
fn request_framing_rejects_zero_content_length_before_dispatch() {
    let mut headers = valid_request_headers();
    headers.insert(header::CONTENT_LENGTH, HeaderValue::from_static("0"));
    assert!(matches!(
        Request::validate(&Method::POST, "HTTP/1.1", STOP, &headers, "localhost"),
        Err(Code::InvalidArgument)
    ));
}

#[test]
fn request_framing_rejects_repeated_json_accept_headers() {
    let mut headers = valid_request_headers();
    headers.append(header::ACCEPT, HeaderValue::from_static(http::JSON));
    assert!(matches!(
        Request::validate(&Method::POST, "HTTP/1.1", STOP, &headers, "localhost"),
        Err(Code::InvalidArgument)
    ));
}

#[test]
fn expired_operation_replies_are_unauthorized() {
    let reply = Reply::error(Code::Expired);
    assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
}

async fn contract(rig: &Rig) -> [String; 3] {
    rig.admission
        .update(|_, policy| policy.read_available = false)
        .unwrap();
    error(
        &rig.request(Transport::Tcp, ATTACH, &rig.bootstrap, ATTACH_BODY)
            .await,
        401,
        Code::Unauthenticated,
        &[&rig.bootstrap],
    );
    error(
        &rig.request(
            Transport::Unix,
            ATTACH,
            &rig.bootstrap,
            &ATTACH_BODY.replace("operator", PRIVATE_INPUT),
        )
        .await,
        403,
        Code::PermissionDenied,
        &[&rig.bootstrap, PRIVATE_INPUT],
    );
    let (id, handle) = rig.attach(ATTACH_BODY).await;
    let (reader_id, reader) = rig.attach(READ_BODY).await;
    for transport in [Transport::Tcp, Transport::Unix] {
        error(
            &rig.request(transport, ATTACH, &handle, ATTACH_BODY).await,
            401,
            Code::Unauthenticated,
            &[&handle],
        );
        framing(rig, transport, &handle).await;
        let host = rig.host(transport);
        let valid = String::from_utf8(post(STOP, &host, &handle, "{}")).unwrap();
        for bad in [
            valid.replace(&format!("Authorization: Bearer {handle}\r\n"), ""),
            valid.replace("Bearer ", "Basic "),
            valid.replace(
                &format!("Bearer {handle}"),
                &format!("Bearer {handle}, Bearer {OTHER}"),
            ),
            valid.replace(
                "Authorization:",
                &format!("Authorization: Bearer {handle}\r\nAuthorization:"),
            ),
        ] {
            error(
                &rig.exchange(transport, bad.as_bytes()).await,
                401,
                Code::Unauthenticated,
                &[&handle],
            );
        }
        let before = rig.starts();
        for bearer in [rig.bootstrap.as_str(), OTHER] {
            error(
                &rig.request(transport, STOP, bearer, "{}").await,
                401,
                Code::Unauthenticated,
                &[bearer],
            );
        }
        error(
            &rig.request(transport, STOP, &reader, "{}").await,
            403,
            Code::PermissionDenied,
            &[&reader],
        );
        error(
            &rig.request(transport, "/v1/wallet/submit", &handle, "{}")
                .await,
            403,
            Code::HumanActionRequired,
            &[&handle],
        );
        error(
            &rig.request(transport, "/v1/node/logs", &reader, "{}").await,
            409,
            Code::MissingData,
            &[&reader],
        );
        // Admission checks scope before asking the fixture for read data.
        error(
            &rig.request(transport, "/v1/node/logs", &handle, "{}").await,
            403,
            Code::PermissionDenied,
            &[&handle],
        );
        error(
            &rig.request(transport, &format!("/v1/{PRIVATE_TARGET}"), &handle, "{}")
                .await,
            404,
            Code::NotFound,
            &[&handle, PRIVATE_TARGET],
        );
        for entry in LOCAL_ENTRIES {
            let path = format!("/v1/{}", entry.command.replace(' ', "/"));
            // The dashboard's approval/approve shares the console's spelling.
            // As a declared route it refuses a handle that lacks it.
            let (status, code) = if crate::local::manifest::OPERATIONS
                .iter()
                .any(|row| path == format!("/v1/{}", row.name))
            {
                (403, Code::PermissionDenied)
            } else {
                (404, Code::NotFound)
            };
            error(
                &rig.request(transport, &path, &handle, "{}").await,
                status,
                code,
                &[&handle],
            );
        }
        let private_body = format!(r#"{{"unexpected":"{PRIVATE_INPUT}"}}"#);
        error(
            &rig.request(transport, STOP, &handle, &private_body).await,
            400,
            Code::InvalidArgument,
            &[&handle, PRIVATE_INPUT],
        );
        error(
            &rig.request(transport, STOP, &handle, "{}{}").await,
            400,
            Code::InvalidArgument,
            &[&handle],
        );
        error(
            &rig.request(transport, REVOKE, &reader, &revoke_body(&id))
                .await,
            403,
            Code::PermissionDenied,
            &[&reader, &id],
        );
        assert_eq!(rig.starts(), before, "rejected request started an effect");

        let mut max_body = String::with_capacity(JSON_BYTES);
        max_body.push('{');
        max_body.extend(std::iter::repeat_n(' ', JSON_BYTES - 2));
        max_body.push('}');
        let ok = rig.request(transport, STOP, &handle, &max_body).await;
        assert_eq!(
            response(&ok, 200)
                .get("data")
                .unwrap()
                .get("accepted")
                .and_then(Value::as_bool),
            Some(true)
        );
        for (code, status) in [(Code::Internal, 500), (Code::Busy, 409)] {
            rig.admission
                .update(|_, policy| policy.stop_error = Some(code))
                .unwrap();
            error(
                &rig.request(transport, STOP, &handle, "{}").await,
                status,
                code,
                &[&handle],
            );
        }
        rig.admission
            .update(|_, policy| policy.stop_error = None)
            .unwrap();
        assert_eq!(rig.starts(), before + 3);
    }

    error(
        &rig.request(
            Transport::Tcp,
            REVOKE,
            &rig.bootstrap,
            &revoke_body(&reader_id),
        )
        .await,
        401,
        Code::Unauthenticated,
        &[&rig.bootstrap],
    );
    response(
        &rig.request(
            Transport::Unix,
            REVOKE,
            &rig.bootstrap,
            &revoke_body(&reader_id),
        )
        .await,
        200,
    );
    error(
        &rig.request(Transport::Tcp, STOP, &reader, "{}").await,
        401,
        Code::Unauthenticated,
        &[&reader],
    );

    let (self_id, self_handle) = rig.attach(READ_BODY).await;
    response(
        &rig.request(Transport::Tcp, REVOKE, &self_handle, &revoke_body(&self_id))
            .await,
        200,
    );
    error(
        &rig.request(Transport::Unix, STOP, &self_handle, "{}").await,
        401,
        Code::Unauthenticated,
        &[&self_handle],
    );

    rig.fixture.time.store(2_000, Ordering::Relaxed);
    for transport in [Transport::Tcp, Transport::Unix] {
        error(
            &rig.request(transport, STOP, &handle, "{}").await,
            401,
            Code::Unauthenticated,
            &[&handle],
        );
    }
    assert_eq!(rig.starts(), 6);
    [handle, reader, self_handle]
}

fn revoke_body(id: &str) -> String {
    format!(r#"{{"id":"{id}"}}"#)
}

#[tokio::test]
async fn wire_contract() {
    contract(&Rig::new()).await;
}

#[tokio::test]
async fn closes_after_one_request() {
    let rig = Rig::new();
    let (_, handle) = rig.attach(ATTACH_BODY).await;
    for transport in [Transport::Tcp, Transport::Unix] {
        let request = post(STOP, &rig.host(transport), &handle, "{}");
        let pipelined = [request.as_slice(), request.as_slice()].concat();
        let starts = rig.starts();
        response(&rig.exchange(transport, &pipelined).await, 200);
        assert_eq!(rig.starts(), starts + 1);
    }
}

#[tokio::test]
async fn bound_tcp_and_unix_wire_contract() {
    let mut rig = Rig::new();
    let listeners = match Listeners::bind(
        0,
        &rig.fixture.data,
        &rig.fixture.data_path(),
        &rig.fixture.data_path(),
    )
    .await
    {
        Ok(listeners) => listeners,
        Err(error) if bind_denied(&error) => return,
        Err(error) => panic!("bind local listeners: {error}"),
    };
    let tcp = listeners.tcp_addr();
    assert_eq!(listeners.tcp.local_addr().unwrap(), tcp.into());
    assert_eq!(*tcp.ip(), Ipv4Addr::LOCALHOST);
    assert_ne!(tcp.port(), 0);
    let unix = listeners.unix_path().to_owned();
    assert_eq!(
        fs::metadata(&unix).unwrap().permissions().mode() & 0o7777,
        0o600
    );
    let (stop, shutdown) = oneshot::channel();
    let running =
        tokio::spawn(
            listeners.serve(Arc::clone(&rig.admission), |_| Some(launcher()), async {
                let _ = shutdown.await;
            }),
        );
    rig.bound = Some(Bound {
        tcp,
        unix: unix.clone(),
    });
    contract(&rig).await;
    stop.send(()).unwrap();
    running.await.unwrap().unwrap();
    assert!(!unix.exists());
}

#[test]
fn listener_limit_tracks_memory_and_descriptors() {
    let memory_per_slot = CONNECTION_BYTES as u128 * LISTENER_MEMORY_SHARE;
    for slots in [15, 16, 17] {
        assert_eq!(
            connection_limit(Some(slots * memory_per_slot), Some(200)).unwrap(),
            slots as usize
        );
        assert_eq!(
            connection_limit(
                Some(32 * memory_per_slot),
                Some(slots * CONNECTION_DESCRIPTORS)
            )
            .unwrap(),
            slots as usize
        );
    }
    for slots in [2, 16] {
        let boundary = slots * CONNECTION_DESCRIPTORS;
        let limits = [boundary - 1, boundary, boundary + 1]
            .map(|free| connection_limit(Some(32 * memory_per_slot), Some(free)).unwrap());
        assert_eq!(limits, [slots as usize - 1, slots as usize, slots as usize]);
        println!("descriptor boundary={boundary} slots={limits:?}");
    }
    for (boundary, expected) in [
        (memory_per_slot, [1, 1, 1]),
        (2 * memory_per_slot, [1, 2, 2]),
        (16 * memory_per_slot, [15, 16, 16]),
    ] {
        let slots = [boundary - 1, boundary, boundary + 1]
            .map(|memory| connection_limit(Some(memory), Some(200)).unwrap());
        assert_eq!(slots, expected);
        println!("proportional memory boundary={boundary} slots={slots:?}");
    }
    let slot = 33_619_968;
    for (memory, expected) in [
        (0, None),
        (1, None),
        (slot - 1, None),
        (slot, Some(1)),
        (slot + 1, Some(1)),
    ] {
        let slots = connection_limit(Some(memory), Some(17)).ok();
        assert_eq!(slots, expected);
        println!("memory={memory} slots={slots:?}");
    }
    let first = CONNECTION_DESCRIPTORS;
    for free in [first - 1, first, first + 1] {
        let slots = connection_limit(Some(32 * memory_per_slot), Some(free));
        if free < first {
            assert!(matches!(slots, Err(ListenerCapacity::ShortDescriptors)));
        } else {
            assert_eq!(slots.as_ref().unwrap(), &1);
        }
        println!("descriptors={free} slots={slots:?}");
    }
    assert!(matches!(
        connection_limit(Some(slot - 1), Some(32)),
        Err(ListenerCapacity::ShortMemory)
    ));
    for descriptors in [None, Some(1024)] {
        assert!(matches!(
            connection_limit(None, descriptors),
            Err(ListenerCapacity::UnknownMemory)
        ));
    }
    assert!(matches!(
        connection_limit(Some(memory_per_slot), None),
        Err(ListenerCapacity::UnknownDescriptors)
    ));
    assert!(matches!(
        connection_limit(Some(u128::MAX), Some(u128::MAX)),
        Err(ListenerCapacity::UnknownDescriptors)
    ));
    println!("missing memory, descriptors, or both refused");
    println!("unrepresentable slot count refused");
}

#[tokio::test]
async fn listener_descriptor_budget_at_soft_limit_32() {
    const CHILD: &str = "NACRE_TEST_DESCRIPTOR_BUDGET_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let output = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "local::connection::tests::listener_descriptor_budget_at_soft_limit_32",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success(),
            "{stdout}\n{}",
            String::from_utf8_lossy(&output.stderr)
        );
        print!("{stdout}");
        return;
    }

    use nix::sys::resource::setrlimit;

    let tree = super::super::roots::tests::TestTree::new();
    let path = tree.0.join("descriptor");
    fs::write(&path, []).unwrap();
    let probe = fs::File::open(&path).unwrap();
    let measure = || descriptor_headroom(CONNECTION_BYTES as u128, &probe);
    let (soft, hard) = getrlimit(Resource::RLIMIT_NOFILE).unwrap();
    setrlimit(Resource::RLIMIT_NOFILE, 32, hard).unwrap();
    let mut held = Vec::new();
    loop {
        match fs::File::open(&path) {
            Ok(file) => held.push(file),
            Err(error) => {
                assert_eq!(
                    error.raw_os_error(),
                    Some(rustix::io::Errno::MFILE.raw_os_error())
                );
                break;
            }
        }
    }
    assert!(matches!(
        descriptor_directory_headroom(&tree.0, 32),
        Err(ListenerCapacity::DescriptorSourceIo(error))
            if error.raw_os_error() == Some(rustix::io::Errno::MFILE.raw_os_error())
    ));
    #[cfg(target_os = "linux")]
    assert!(matches!(
        measure(),
        Err(ListenerCapacity::DescriptorSourceIo(error))
            if error.raw_os_error() == Some(rustix::io::Errno::MFILE.raw_os_error())
    ));
    #[cfg(target_os = "macos")]
    assert_eq!(measure().unwrap(), 0);
    let mut retry = None;
    let recovered = || fs::File::open(&path);
    assert!(
        accept_after(&mut retry, AcceptSocket::Unix, async || recovered())
            .await
            .unwrap()
            .is_none()
    );
    drop(held.pop().unwrap());
    assert_eq!(measure().unwrap(), 1);
    assert!(
        accept_after(&mut retry, AcceptSocket::Unix, async || recovered())
            .await
            .unwrap()
            .is_some()
    );
    println!("soft=32 exhausted, recovery after one descriptor closes=ok");

    // Let Darwin grow its initial descriptor table before lowering the limit
    // again, so every number below the review limit can be used.
    drop(held);
    setrlimit(Resource::RLIMIT_NOFILE, soft, hard).unwrap();
    let (_node_tree, admission, handles) =
        super::super::daemon::tests::descriptor_budget_fixture().await;
    // The review limit leaves exactly the largest free count below reachable
    // above the descriptors this process keeps open. Those differ by host:
    // the running archive keeps spill's commit gate open besides the writer
    // lease, and Linux's event loop also holds an eventfd waker.
    let cases = [
        (4, None),
        (5, Some(1)),
        (6, Some(1)),
        (9, Some(1)),
        (10, Some(2)),
        (11, Some(2)),
    ];
    let boundary = SIDECAR_MINIMUM_DESCRIPTORS as u128;
    let most = cases.iter().map(|(free, _)| *free).max().unwrap();
    // Darwin enforces min(RLIMIT_NOFILE, kern.maxfilesperproc), and the
    // headroom is measured against that effective limit.
    #[cfg(target_os = "macos")]
    let effective = (soft as u128).min(super::darwin_max_files_per_process().unwrap());
    #[cfg(not(target_os = "macos"))]
    let effective = soft as u128;
    let review = effective - measure().unwrap() + most.max(boundary + 1);
    drop(rustix::io::fcntl_dupfd_cloexec(&probe, review as i32 - 1).unwrap());
    setrlimit(Resource::RLIMIT_NOFILE, review as u64, hard).unwrap();
    let memory = Some(32 * LISTENER_MEMORY_SHARE * CONNECTION_BYTES as u128);
    let read = async |handle, source, expected| {
        let body = format!(r#"{{"source":{source}}}"#);
        let wire = post("/v1/chain/block", "localhost", handle, &body);
        let (client, server) = duplex(4096);
        let (reply, ()) = tokio::join!(
            exchange(client, &wire),
            serve_one(&admission, server, "localhost", None),
        );
        let reply = response(&reply, 200);
        assert_eq!(
            reply
                .get("data")
                .and_then(|data| data.get("type"))
                .and_then(Value::as_str),
            Some(expected)
        );
    };
    for (free, expected) in cases {
        let held: Vec<_> = (free..measure().unwrap())
            .map(|_| probe.try_clone().unwrap())
            .collect();
        assert_eq!(measure().unwrap(), free);
        let limit = measured_connection_limit(memory, &probe, None);
        assert_eq!(
            measured_connection_limit(memory, &probe, Some(free + CONNECTION_DESCRIPTORS)).ok(),
            expected
        );
        assert_eq!(limit.as_ref().ok().copied(), expected);
        let Ok(slots) = limit else {
            assert!(matches!(limit, Err(ListenerCapacity::ShortDescriptors)));
            assert!(matches!(
                host_connection_limit(&probe, None),
                Err(ListenerCapacity::DescriptorIo(error))
                    if error.raw_os_error() == Some(rustix::io::Errno::MFILE.raw_os_error())
            ));
            #[cfg(target_os = "macos")]
            {
                let accepted = probe.try_clone().unwrap();
                assert!(matches!(
                    accepted_capacity(&accepted),
                    Err(ListenerCapacity::ShortDescriptors)
                ));
                drop(held);
                assert!(accepted_capacity(&accepted).is_ok());
                println!("post-accept sample refused with 3 free and recovered after release");
            }
            println!("soft={review} free={free} slots=refused");
            continue;
        };
        // Pair the request in memory and give it a real descriptor from the
        // pool, just like every stalled connection.
        let accepted: Vec<_> = (0..slots).map(|_| probe.try_clone().unwrap()).collect();
        assert_eq!(measure().unwrap(), free - slots as u128);
        #[cfg(target_os = "macos")]
        assert!(accepted_capacity(&accepted[0]).is_ok());
        read(&handles[0], r#"{"height":"0"}"#, "Genesis").await;
        drop(accepted);
        drop(held);
        println!(
            "soft={review} free={free} slots={slots} Genesis=ok reserve={}",
            free - slots as u128
        );
    }

    // Keep an accepted slot charged while the supervisor goes from its
    // steady IPC pair through backoff and the peak for the new launch.
    let peak = Sidecar::RELAUNCH_DESCRIPTORS as u128;
    for (free, handle) in [
        (boundary - 1, None),
        (boundary, Some(&handles[1])),
        (boundary + 1, Some(&handles[2])),
    ] {
        let _held: Vec<_> = (free..measure().unwrap())
            .map(|_| probe.try_clone().unwrap())
            .collect();
        let allowance = sidecar_listener_allowance(Some(measure().unwrap()));
        let _lock = probe.try_clone().unwrap();
        let ipc = [probe.try_clone().unwrap(), probe.try_clone().unwrap()];
        assert_eq!(measure().unwrap(), free - 3);
        drop(ipc);
        assert_eq!(measure().unwrap(), free - 1);
        let Some(handle) = handle else {
            assert!(matches!(allowance, Err(ListenerCapacity::ShortDescriptors)));
            assert_eq!(
                measured_connection_limit(memory, &probe, None).unwrap(),
                ((free - 1) / CONNECTION_DESCRIPTORS) as usize
            );
            println!("baseline={free} slots=refused during backoff");
            continue;
        };
        let allowance = allowance.unwrap();
        let slots = measured_connection_limit(memory, &probe, Some(allowance)).unwrap();
        assert_eq!(slots, 1);
        let accepted = probe.try_clone().unwrap();
        #[cfg(target_os = "macos")]
        assert!(accepted_capacity(&accepted).is_ok());
        read(handle, r#"{"height":"0"}"#, "Genesis").await;
        let relaunch: Vec<_> = (1..peak).map(|_| probe.try_clone().unwrap()).collect();
        assert_eq!(measure().unwrap(), allowance - slots as u128);
        #[cfg(target_os = "macos")]
        assert!(accepted_capacity(&accepted).is_ok());
        read(handle, r#"{"height":"0"}"#, "Genesis").await;
        read(handle, r#"{"head":true}"#, "BlockHeader").await;
        println!(
            "baseline={free} slots={slots} relaunch peak: stored Genesis and first BlockHeader=ok"
        );
        drop(relaunch);
        let _ipc = [probe.try_clone().unwrap(), probe.try_clone().unwrap()];
        assert_eq!(measure().unwrap(), free - 3 - slots as u128);
        #[cfg(target_os = "macos")]
        assert!(accepted_capacity(&accepted).is_ok());
        read(handle, r#"{"height":"0"}"#, "Genesis").await;
        read(handle, r#"{"head":true}"#, "BlockHeader").await;
        println!("baseline={free} slots={slots} generation 2: stored Genesis and BlockHeader=ok");
        drop(accepted);
    }
    setrlimit(Resource::RLIMIT_NOFILE, soft, hard).unwrap();
}

#[tokio::test]
async fn accepted_capacity_refusal_keeps_the_wire_reason_and_allows_the_next_client() {
    use rustix::io::Errno;

    let rig = Rig::new();
    let (_, handle) = rig.attach(ATTACH_BODY).await;
    let before = rig.starts();
    let padded = format!("{{{}}}", " ".repeat(256 * 1024));
    let wire = post(STOP, "localhost", &handle, &padded);
    for (sample, reason) in [
        (ListenerCapacity::ShortMemory, RefusalReason::CapacityShort),
        (
            ListenerCapacity::UnknownMemory,
            RefusalReason::MeasurementUnavailable,
        ),
        (
            ListenerCapacity::DescriptorSourceIo(Errno::NOENT.into()),
            RefusalReason::MeasurementUnavailable,
        ),
        (
            ListenerCapacity::DescriptorSourceIo(Errno::ACCESS.into()),
            RefusalReason::HostAccessDenied,
        ),
        (
            ListenerCapacity::DescriptorIo(Errno::MFILE.into()),
            RefusalReason::DescriptorShortage,
        ),
        (
            ListenerCapacity::MemoryIo(Errno::NFILE.into()),
            RefusalReason::DescriptorShortage,
        ),
    ] {
        let (client, server) = UnixStream::pair().unwrap();
        let (reply, ()) = tokio::join!(
            exchange(client, &wire),
            serve_connection(
                &rig.admission,
                server,
                "localhost",
                None,
                Ok(None),
                Err(sample)
            ),
        );
        let reply = response(&reply, http::status(Some(reason.code())).as_u16());
        let error = reply.get("error").unwrap();
        let (message, hint) = reason.text();
        for (field, expected) in [
            ("code", reason.code().as_str()),
            ("message", message),
            ("hint", hint),
        ] {
            assert_eq!(error.get(field).and_then(Value::as_str), Some(expected));
        }
        assert_eq!(error.get("deadline"), Some(&Value::Null));
        assert_eq!(rig.starts(), before);
        println!(
            "accepted client refused: {} ({message})",
            reason.code().as_str()
        );
    }
    let (client, server) = UnixStream::pair().unwrap();
    let capacity = accepted_capacity(&server);
    let wire = post(STOP, "localhost", &handle, "{}");
    let (reply, ()) = tokio::join!(
        exchange(client, &wire),
        serve_connection(
            &rig.admission,
            server,
            "localhost",
            None,
            Ok(None),
            capacity
        ),
    );
    response(&reply, 200);
    assert_eq!(rig.starts(), before + 1);
    println!("next client: HTTP 200, one effect started");
}

#[test]
fn listener_memory_keeps_native_errors_until_reporting() {
    let absent = listener_memory_sample(Ok(None)).unwrap_err();
    assert!(matches!(absent, ListenerCapacity::UnknownMemory));
    let failure = Failure::ListenerCapacity(absent);
    assert_eq!(failure.details().1, Code::Unavailable);

    for (errno, code) in [
        (rustix::io::Errno::ACCESS, Code::PermissionDenied),
        (rustix::io::Errno::MFILE, Code::LimitExceeded),
        (rustix::io::Errno::NFILE, Code::LimitExceeded),
    ] {
        let reason = listener_memory_sample(Err(errno.into())).unwrap_err();
        assert!(matches!(
            &reason,
            ListenerCapacity::MemoryIo(error) if error.raw_os_error() == Some(errno.raw_os_error())
        ));
        let failure = Failure::ListenerCapacity(reason);
        assert_eq!(failure.details(), Failure::input_io(errno.into()).details());
        assert_eq!(failure.details().1, code);
    }
}

#[test]
fn sidecar_listener_allowance_requires_one_slot() {
    let boundary = SIDECAR_MINIMUM_DESCRIPTORS as u128;
    assert!(matches!(
        sidecar_listener_allowance(None),
        Err(ListenerCapacity::UnknownDescriptors)
    ));
    assert!(matches!(
        sidecar_listener_allowance(Some(boundary - 1)),
        Err(ListenerCapacity::ShortDescriptors)
    ));

    assert_eq!(
        sidecar_listener_allowance(Some(boundary)).unwrap(),
        CONNECTION_DESCRIPTORS
    );
    assert_eq!(
        sidecar_listener_allowance(Some(boundary + 1)).unwrap(),
        CONNECTION_DESCRIPTORS + 1
    );
}

#[tokio::test]
async fn listener_resource_errors_back_off_and_retry() {
    for errno in [
        rustix::io::Errno::MFILE,
        rustix::io::Errno::NFILE,
        rustix::io::Errno::NOBUFS,
        rustix::io::Errno::NOMEM,
    ] {
        let mut retry = None;
        let mut healthy = None;
        let (held_descriptor, _) = UnixStream::pair().unwrap();
        let exhausted = accept_after(&mut retry, AcceptSocket::Unix, async || {
            Err::<UnixStream, _>(errno.into())
        });
        assert!(exhausted.await.unwrap().is_none());
        let deadline = retry.unwrap();
        assert!(
            accept_after(&mut healthy, AcceptSocket::Tcp, async || UnixStream::pair()
                .map(|(stream, _)| stream))
            .await
            .unwrap()
            .is_some()
        );
        drop(held_descriptor);
        let recovered = accept_after(&mut retry, AcceptSocket::Unix, async || {
            assert!(Instant::now() >= deadline);
            UnixStream::pair().map(|(stream, _)| stream)
        });
        assert!(
            timeout(Duration::from_secs(2), recovered)
                .await
                .unwrap()
                .unwrap()
                .is_some()
        );
        assert!(retry.is_none());
    }
    let fatal = accept_after(&mut None, AcceptSocket::Unix, async || {
        Err::<UnixStream, _>(rustix::io::Errno::BADF.into())
    })
    .await
    .unwrap_err();
    assert_eq!(
        fatal.raw_os_error(),
        Some(rustix::io::Errno::BADF.raw_os_error())
    );
}

#[tokio::test]
async fn connection_errors_allow_the_next_accept() {
    use rustix::io::Errno;

    for socket in [AcceptSocket::Tcp, AcceptSocket::Unix] {
        let mut retry = None;
        for errno in [
            Errno::CONNABORTED,
            Errno::CONNRESET,
            Errno::INTR,
            Errno::PROTO,
            Errno::AGAIN,
        ] {
            assert_eq!(
                accept_after(&mut retry, socket, async || Err::<u8, _>(errno.into()))
                    .await
                    .unwrap(),
                None
            );
            assert_eq!(retry, None);
            assert_eq!(
                accept_after(&mut retry, socket, async || Ok(1))
                    .await
                    .unwrap(),
                Some(1)
            );
        }
        for errno in [
            Errno::BADF,
            Errno::NOTSOCK,
            Errno::INVAL,
            Errno::FAULT,
            Errno::ACCESS,
        ] {
            let error = accept_after(&mut retry, socket, async || Err::<u8, _>(errno.into()))
                .await
                .unwrap_err();
            assert_eq!(error.raw_os_error(), Some(errno.raw_os_error()));
        }
    }

    #[cfg(target_os = "linux")]
    for errno in [
        Errno::NETDOWN,
        Errno::NOPROTOOPT,
        Errno::HOSTDOWN,
        Errno::NONET,
        Errno::HOSTUNREACH,
        Errno::OPNOTSUPP,
        Errno::NETUNREACH,
        Errno::PERM,
        Errno::SOCKTNOSUPPORT,
        Errno::PROTONOSUPPORT,
        Errno::TIMEDOUT,
    ] {
        assert!(AcceptSocket::Tcp.can_continue(&errno.into()));
        assert!(!AcceptSocket::Unix.can_continue(&errno.into()));
    }
}

type AcceptProbe = Box<dyn FnMut(AcceptSocket) -> io::Result<()> + Send>;

tokio::task_local! {
    static ACCEPT_PROBE: std::cell::RefCell<AcceptProbe>;
}

pub(super) fn accept_probe(socket: AcceptSocket) -> io::Result<()> {
    ACCEPT_PROBE
        .try_with(|probe| probe.borrow_mut()(socket))
        .unwrap_or(Ok(()))
}

#[tokio::test]
async fn bound_listeners_serve_after_a_connection_error() {
    let mut rig = Rig::new();
    let data = rig.fixture.data_path();
    let listeners = match Listeners::bind(0, &rig.fixture.data, &data, &data).await {
        Ok(listeners) => listeners,
        Err(error) if bind_denied(&error) => return,
        Err(error) => panic!("bind local listeners: {error}"),
    };
    rig.bound = Some(Bound {
        tcp: listeners.tcp_addr(),
        unix: listeners.unix_path().to_owned(),
    });
    let (stop, shutdown) = oneshot::channel();
    let mut tcp_failed = false;
    let mut unix_failed = false;
    let probe: AcceptProbe = Box::new(move |socket| {
        let failed = match socket {
            AcceptSocket::Tcp => &mut tcp_failed,
            AcceptSocket::Unix => &mut unix_failed,
        };
        if std::mem::replace(failed, true) {
            Ok(())
        } else {
            Err(rustix::io::Errno::CONNABORTED.into())
        }
    });
    let running = tokio::spawn(ACCEPT_PROBE.scope(
        std::cell::RefCell::new(probe),
        listeners.serve_with(2, Arc::clone(&rig.admission), |_| None, async {
            let _ = shutdown.await;
        }),
    ));
    for transport in [Transport::Tcp, Transport::Unix] {
        let failed = timeout(
            Duration::from_secs(2),
            rig.exchange(transport, b"invalid request head\r\n\r\n"),
        )
        .await
        .unwrap();
        assert!(failed.is_empty());
        let reply = timeout(
            Duration::from_secs(2),
            rig.request(transport, STOP, OTHER, "{}"),
        )
        .await
        .unwrap();
        error(&reply, 401, Code::Unauthenticated, &[]);
    }
    stop.send(()).unwrap();
    running.await.unwrap().unwrap();
}

#[tokio::test]
async fn bound_listeners_stop_during_descriptor_shortage_delay() {
    let rig = Rig::new();
    let data = rig.fixture.data_path();
    let listeners = match Listeners::bind(0, &rig.fixture.data, &data, &data).await {
        Ok(listeners) => listeners,
        Err(error) if bind_denied(&error) => return,
        Err(error) => panic!("bind local listeners: {error}"),
    };
    let delayed = Arc::new(tokio::sync::Notify::new());
    let notify = Arc::clone(&delayed);
    let mut tcp_failed = false;
    let mut unix_failed = false;
    let probe: AcceptProbe = Box::new(move |socket| {
        let failed = match socket {
            AcceptSocket::Tcp => &mut tcp_failed,
            AcceptSocket::Unix => &mut unix_failed,
        };
        assert!(
            !std::mem::replace(failed, true),
            "accept ran again before shutdown"
        );
        if tcp_failed && unix_failed {
            notify.notify_one();
        }
        Err(rustix::io::Errno::MFILE.into())
    });
    timeout(
        Duration::from_secs(2),
        ACCEPT_PROBE.scope(
            std::cell::RefCell::new(probe),
            listeners.serve_with(2, Arc::clone(&rig.admission), |_| None, delayed.notified()),
        ),
    )
    .await
    .unwrap()
    .unwrap();
}

#[cfg(target_os = "macos")]
#[derive(Clone, Copy)]
enum InventoryBudget {
    Below,
    Exact,
    Above,
    RefuseAllocation,
}

#[cfg(target_os = "macos")]
thread_local! {
    static INVENTORY_BUDGET: Cell<Option<InventoryBudget>> = const { Cell::new(None) };
}

#[cfg(target_os = "macos")]
pub(super) fn descriptor_inventory_budget(
    bytes: u128,
    memory: u128,
    entries: usize,
) -> (u128, usize) {
    match INVENTORY_BUDGET.get() {
        Some(InventoryBudget::Below) => (bytes - 1, entries),
        Some(InventoryBudget::Exact) => (bytes, entries),
        Some(InventoryBudget::Above) => (bytes + 1, entries),
        Some(InventoryBudget::RefuseAllocation) => (bytes, usize::MAX),
        None => (memory, entries),
    }
}

#[cfg(target_os = "macos")]
#[test]
fn listener_sizing_checks_the_macos_inventory_memory_and_allocation() {
    const CHILD: &str = "NACRE_TEST_DESCRIPTOR_INVENTORY_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let output = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "local::connection::tests::listener_sizing_checks_the_macos_inventory_memory_and_allocation"])
            .env(CHILD, "1")
            .output().unwrap();
        assert!(
            output.status.success(),
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }

    let probe = fs::File::open(".").unwrap();
    for (row, short) in [
        (InventoryBudget::Below, true),
        (InventoryBudget::Exact, false),
        (InventoryBudget::Above, false),
        (InventoryBudget::RefuseAllocation, true),
    ] {
        INVENTORY_BUDGET.set(Some(row));
        for result in [
            available_descriptors(&probe),
            host_connection_limit(&probe, None).map(|limit| limit as u128),
        ] {
            if short {
                assert!(
                    matches!(result, Err(ListenerCapacity::ShortMemory)),
                    "{result:?}"
                );
            } else {
                assert!(result.unwrap() > 0);
            }
        }
    }
    INVENTORY_BUDGET.set(None);
}

#[tokio::test]
async fn bound_listeners_share_slots_and_resume_after_a_close() {
    let mut rig = Rig::new();
    let listeners = match Listeners::bind(
        0,
        &rig.fixture.data,
        &rig.fixture.data_path(),
        &rig.fixture.data_path(),
    )
    .await
    {
        Ok(listeners) => listeners,
        Err(error) if bind_denied(&error) => return,
        Err(error) => panic!("bind local listeners: {error}"),
    };
    let memory = 4 * CONNECTION_BYTES as u128 * LISTENER_MEMORY_SHARE;
    let limit = connection_limit(Some(memory), Some(100)).unwrap();
    assert_eq!(limit, 4);
    let unix = listeners.unix_path().to_owned();
    rig.bound = Some(Bound {
        tcp: listeners.tcp_addr(),
        unix: unix.clone(),
    });
    let (stop, shutdown) = oneshot::channel();
    let (accepted, mut accepts) = tokio::sync::mpsc::unbounded_channel();
    let running = tokio::spawn(listeners.serve_with(
        limit,
        Arc::clone(&rig.admission),
        move |_| {
            accepted.send(()).unwrap();
            Some(LauncherPeer::Bound(launcher()))
        },
        async {
            let _ = shutdown.await;
        },
    ));
    let connect_stalled = async || UnixStream::connect(&unix).await.unwrap();
    let mut in_flight = Vec::new();
    let deadline = Duration::from_secs(2);
    for _ in 0..limit - 1 {
        in_flight.push(connect_stalled().await);
        assert_eq!(timeout(deadline, accepts.recv()).await.unwrap(), Some(()));
    }
    let reply = timeout(deadline, rig.request(Transport::Tcp, STOP, OTHER, "{}"))
        .await
        .unwrap();
    error(&reply, 401, Code::Unauthenticated, &[]);

    in_flight.push(connect_stalled().await);
    assert_eq!(timeout(deadline, accepts.recv()).await.unwrap(), Some(()));
    let tcp = rig.request(Transport::Tcp, STOP, OTHER, "{}");
    let unix = rig.request(Transport::Unix, STOP, OTHER, "{}");
    tokio::pin!(tcp, unix);
    tokio::select! {
        _ = &mut tcp => panic!("TCP accepted past the shared limit"),
        _ = &mut unix => panic!("Unix accepted past the shared limit"),
        () = tokio::time::sleep(Duration::from_millis(50)) => {}
    }
    drop(in_flight.pop().unwrap());
    let (tcp, unix) = timeout(deadline, async { tokio::join!(&mut tcp, &mut unix) })
        .await
        .unwrap();
    for reply in [tcp, unix] {
        error(&reply, 401, Code::Unauthenticated, &[]);
    }
    drop(in_flight);
    stop.send(()).unwrap();
    running.await.unwrap().unwrap();
}

#[tokio::test]
async fn unix_socket_requires_private_approved_directory_and_preserves_existing_entries() {
    let rig = Rig::new();
    let path = rig.fixture.data_path();
    let unix = path.join(SOCKET_NAME);

    let public = path.join("public");
    fs::create_dir(&public).unwrap();
    fs::set_permissions(&public, fs::Permissions::from_mode(0o755)).unwrap();
    let root = Root::test_approved(&public);
    assert!(matches!(
        SocketFile::bind(&root, &public, &public).await,
        Err(ListenError::Unverified(_))
    ));
    assert!(matches!(
        SocketFile::bind(&rig.fixture.data, &public, &public).await,
        Err(ListenError::Unverified(_))
    ));

    fs::write(&unix, b"preserve").unwrap();
    assert!(matches!(
        SocketFile::bind(&rig.fixture.data, &path, &path).await,
        Err(ListenError::Setup(error)) if error.kind() == io::ErrorKind::AddrInUse
    ));
    assert_eq!(fs::read(&unix).unwrap(), b"preserve");
    fs::remove_file(&unix).unwrap();

    std::os::unix::fs::symlink(&public, &unix).unwrap();
    assert!(matches!(
        SocketFile::bind(&rig.fixture.data, &path, &path).await,
        Err(ListenError::Setup(error)) if error.kind() == io::ErrorKind::AddrInUse
    ));
    assert_eq!(fs::read_link(&unix).unwrap(), public);
    fs::remove_file(&unix).unwrap();
}

#[test]
fn socket_permissions_are_checked_from_the_first_stat() {
    let tree = crate::local::roots::tests::TestTree::new();
    let data = Root::test_approved(&tree.0);
    let (stream, _) = std::os::unix::net::UnixStream::pair().unwrap();
    let mut stat = rustix::fs::fstat(&stream).unwrap();
    stat.st_mode = (stat.st_mode & !0o7777) | 0o600;
    let mut socket = SocketFile {
        data,
        path: tree.0.join(SOCKET_NAME),
        stat,
    };

    // An already private socket skips chmod. No filesystem bind is needed
    // to exercise the decision based on the saved stat.
    socket.set_private_mode().unwrap();

    socket.stat.st_mode |= 0o055;
    fs::set_permissions(&tree.0, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(matches!(
        socket.set_private_mode(),
        Err(ListenError::Unverified(_))
    ));
}

#[tokio::test]
async fn bound_unix_socket_recovers_after_close_and_preserves_live_listener() {
    let rig = Rig::new();
    let path = rig.fixture.data_path();
    let unix = path.join(SOCKET_NAME);
    let stale = UnixSocket::new_stream().unwrap();
    match stale.bind(&unix).map_err(ListenError::Bind) {
        Ok(()) => (),
        Err(error) if bind_denied(&error) => return,
        Err(error) => panic!("bind Unix listener: {error}"),
    }
    let creation_mode = rustix::fs::statat(
        rig.fixture.data.launcher_dir(),
        SOCKET_NAME,
        AtFlags::SYMLINK_NOFOLLOW,
    )
    .unwrap()
    .st_mode
        & 0o7777;
    drop(stale.listen(u32::MAX).unwrap());
    let (listener, socket) = SocketFile::bind(&rig.fixture.data, &path, &path)
        .await
        .unwrap();
    assert_eq!(socket.stat.st_mode & 0o7777, creation_mode);
    assert_eq!(
        fs::metadata(&unix).unwrap().permissions().mode() & 0o7777,
        0o600
    );
    assert!(matches!(
        SocketFile::bind(&rig.fixture.data, &path, &path).await,
        Err(ListenError::Setup(error)) if error.kind() == io::ErrorKind::AddrInUse
    ));
    drop((listener, socket));
    assert!(!unix.exists());
}

#[test]
fn socket_setup_eperm_is_not_skippable() {
    let setup = ListenError::Setup(rustix::io::Errno::PERM.into());
    assert!(!setup.can_skip(true));
    let bind = ListenError::Bind(rustix::io::Errno::PERM.into());
    assert!(bind.can_skip(true));
    assert!(!bind.can_skip(false));
    assert!(!ListenError::Bind(rustix::io::Errno::ADDRINUSE.into()).can_skip(true));
}

#[tokio::test]
async fn unix_peer_without_trusted_launcher_context_cannot_attach() {
    let rig = Rig::new();
    let (client, server) = UnixStream::pair().unwrap();
    let wire = post(ATTACH, "localhost", &rig.bootstrap, ATTACH_BODY);
    let (received, ()) = tokio::join!(
        exchange(client, &wire),
        serve_one(&rig.admission, server, "localhost", None),
    );
    error(&received, 401, Code::Unauthenticated, &[&rig.bootstrap]);
}

#[tokio::test]
async fn transport_diagnostics_omit_private_request_data() {
    use crate::local::roots::tests::TestTree;

    const CHILD: &str = "NACRE_TEST_WIRE_CREDENTIAL_DIRECTORY";
    if let Some(path) = std::env::var_os(CHILD) {
        let rig = Rig::new();
        let handles = contract(&rig).await;
        let credentials = [
            rig.bootstrap.as_str(),
            &handles[0],
            &handles[1],
            &handles[2],
        ];
        let dir = Root::test_approved(Path::new(&path));
        private::replace(&dir, "credentials", credentials.join("\n").as_bytes()).unwrap();
        return;
    }
    let tree = TestTree::new();
    let output = Command::new(std::env::current_exe().unwrap())
        .env(CHILD, &tree.0)
        .args([
            "--exact",
            "local::connection::tests::transport_diagnostics_omit_private_request_data",
            "--nocapture",
        ])
        .output()
        .unwrap();
    let stdout = std::str::from_utf8(&output.stdout).unwrap();
    let stderr = std::str::from_utf8(&output.stderr).unwrap();
    assert!(output.status.success(), "wire contract subprocess failed");
    assert!(
        stdout.contains("1 passed"),
        "wire contract subprocess did not run"
    );
    let credentials = fs::read_to_string(tree.0.join("credentials")).unwrap();
    assert_eq!(credentials.lines().count(), 4);
    for private in [
        OTHER,
        PRIVATE_INPUT,
        PRIVATE_TARGET,
        "private-cookie",
        ATTACH_BODY,
    ]
    .into_iter()
    .chain(credentials.lines())
    {
        assert!(
            !stdout.contains(private) && !stderr.contains(private),
            "transport logged private data"
        );
    }
}

#[test]
fn socket_error_conversions_preserve_setup_stage() {
    for setup in [
        ListenError::from(rustix::io::Errno::PERM),
        ListenError::from(io::Error::from(rustix::io::Errno::PERM)),
    ] {
        assert!(matches!(
            &setup,
            ListenError::Setup(error)
                if error.raw_os_error() == Some(rustix::io::Errno::PERM.raw_os_error())
        ));
        assert!(!setup.can_skip(true));
    }
}

#[test]
fn descriptor_directory_distinguishes_denial_absence_and_count() {
    use std::os::fd::AsRawFd;

    let tree = super::super::roots::tests::TestTree::new();
    let path = tree.0.join("descriptors");
    assert!(matches!(
        descriptor_directory_headroom(&path, 8),
        Err(ListenerCapacity::DescriptorSourceIo(error))
            if error.raw_os_error() == Some(rustix::io::Errno::NOENT.raw_os_error())
    ));
    fs::create_dir(&path).unwrap();
    // Keep a descriptor open so the listing probe cannot reuse its number.
    // The second entry is outside the measured limit.
    let held = fs::File::open(&path).unwrap();
    let fd = held.as_raw_fd() as u128;
    let soft = fd + 1;
    let entry = path.join(fd.to_string());
    fs::write(&entry, []).unwrap();
    fs::write(path.join(soft.to_string()), []).unwrap();
    assert_eq!(descriptor_directory_headroom(&path, soft).unwrap(), fd);

    if !Uid::effective().is_root() {
        let mode = fs::metadata(&path).unwrap().permissions();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o000)).unwrap();
        let result = descriptor_directory_headroom(&path, 8);
        fs::set_permissions(&path, mode).unwrap();
        assert!(matches!(
            result,
            Err(ListenerCapacity::DescriptorSourceIo(error))
                if error.raw_os_error() == Some(rustix::io::Errno::ACCESS.raw_os_error())
        ));
    }
    assert!(matches!(
        descriptor_directory_headroom(&entry, soft),
        Err(ListenerCapacity::DescriptorSourceIo(error))
            if error.raw_os_error() == Some(rustix::io::Errno::NOTDIR.raw_os_error())
    ));
}

#[tokio::test]
async fn unix_socket_setup_preserves_native_path_denial() {
    if Uid::effective().is_root() {
        return;
    }

    let tree = super::super::roots::tests::TestTree::new();
    let blocked = tree.0.join("blocked");
    let path = blocked.join("data");
    fs::create_dir_all(&path).unwrap();
    let data = Root::test_approved(&tree.0);
    let mode = fs::metadata(&blocked).unwrap().permissions();
    fs::set_permissions(&blocked, fs::Permissions::from_mode(0o000)).unwrap();
    let result = SocketFile::bind(&data, &path, &path).await;
    fs::set_permissions(&blocked, mode).unwrap();
    assert!(matches!(
        result,
        Err(ListenError::Setup(error))
            if error.raw_os_error() == Some(rustix::io::Errno::ACCESS.raw_os_error())
    ));
}

#[tokio::test]
async fn stale_socket_requires_a_refused_connection() {
    use rustix::io::Errno;

    let (connected, _peer) = UnixStream::pair().unwrap();
    for result in [Some(Ok(connected)), None] {
        assert_eq!(
            check_stale_socket(result).unwrap_err().kind(),
            io::ErrorKind::AddrInUse
        );
    }
    for errno in [
        Errno::NOENT,
        Errno::ACCESS,
        Errno::MFILE,
        Errno::NFILE,
        Errno::IO,
    ] {
        assert_eq!(
            check_stale_socket::<UnixStream>(Some(Err(errno.into())))
                .unwrap_err()
                .raw_os_error(),
            Some(errno.raw_os_error())
        );
    }
    check_stale_socket::<UnixStream>(Some(Err(Errno::CONNREFUSED.into()))).unwrap();
}

#[test]
fn browser_binding_requires_literal_origin_and_rejects_mixed_credentials() {
    const HOST: &str = "127.0.0.1:8080";
    const ORIGIN: &str = "http://127.0.0.1:8080";
    const EXCHANGE: &str = "/v1/auth/exchange";
    let mut headers = valid_request_headers();
    headers.insert(header::HOST, HeaderValue::from_static(HOST));
    headers.remove(header::AUTHORIZATION);
    headers.insert(header::ORIGIN, HeaderValue::from_static(ORIGIN));
    let validate = |path, headers: &HeaderMap| {
        Request::validate_with_origin(&Method::POST, "HTTP/1.1", path, headers, HOST, Some(ORIGIN))
            .map(|_| ())
    };
    assert_eq!(validate(EXCHANGE, &headers), Ok(()));
    headers.insert(
        header::ORIGIN,
        HeaderValue::from_static("http://localhost:8080"),
    );
    assert_eq!(validate(EXCHANGE, &headers), Err(Code::InvalidArgument));
    headers.insert(header::ORIGIN, HeaderValue::from_static(ORIGIN));
    headers.insert(
        header::AUTHORIZATION,
        HeaderValue::from_static("Bearer AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"),
    );
    assert_eq!(validate(EXCHANGE, &headers), Err(Code::InvalidArgument));
    headers.remove(header::AUTHORIZATION);
    headers.insert(
        header::COOKIE,
        HeaderValue::from_static("nacre_session=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"),
    );
    headers.insert("x-nacre-csrf", HeaderValue::from_static(OTHER));
    assert_eq!(validate(EXCHANGE, &headers), Err(Code::InvalidArgument));
    assert_eq!(validate("/v1/node/status", &headers), Ok(()));
    assert_eq!(validate(ATTACH, &headers), Err(Code::Unauthenticated));
    headers.append("x-nacre-csrf", HeaderValue::from_static(OTHER));
    assert_eq!(
        validate("/v1/node/status", &headers),
        Err(Code::Unauthenticated)
    );
}

#[tokio::test]
async fn request_head_and_reply_json_size_boundaries() {
    let empty_head = "POST /v1/node/status HTTP/1.1\r\nX-Pad: \r\n\r\n";
    for size in [HEAD_BYTES - 1, HEAD_BYTES, HEAD_BYTES + 1] {
        let wire = empty_head.replacen(
            "X-Pad: ",
            &format!("X-Pad: {}", "p".repeat(size - empty_head.len())),
            1,
        );
        assert_eq!(wire.len(), size);
        assert_eq!(
            read_head(&mut wire.as_bytes()).await.is_ok(),
            size <= HEAD_BYTES
        );
    }

    for size in [JSON_BYTES - 1, JSON_BYTES, JSON_BYTES + 1] {
        let (client, mut server) = duplex(8192);
        let write = async {
            let mut reader = BufReader::new(&mut server);
            let request = read_head(&mut reader).await.unwrap();
            let length = http::json_length(&request.headers).unwrap();
            let mut body = (&mut reader).take(length as u64);
            tokio::io::copy(&mut body, &mut tokio::io::sink())
                .await
                .unwrap();
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nCache-Control: no-store\r\nContent-Length: {size}\r\n\r\n"
            );
            server.write_all(head.as_bytes()).await.unwrap();
            if size <= JSON_BYTES {
                server.write_all(&vec![b' '; size]).await.unwrap();
            }
        };
        let request = super::exchange_at(client, "localhost", "/v1/node/status", OTHER, b"{}");
        let ((), reply) = tokio::join!(write, request);
        if size <= JSON_BYTES {
            assert_eq!(reply.unwrap().body.len(), size);
        } else {
            assert!(matches!(reply, Err(Failure::Interface(Code::TooLarge))));
        }
    }
}

#[test]
fn filing_reply_deadline_uses_referenced_bytes_and_is_capped() {
    let id = "11".repeat(32);
    let reference =
        |kind, bytes: u64| serde_json::json!({"type": kind, "id": id, "bytes": bytes.to_string()});
    let budget = serde_json::json!({
        "account": id, "key_id": 0, "fee_cap": "0", "spend_cap": "0",
        "expiry": "10", "requests": 1,
    });
    let commit = serde_json::json!({
        "commit": reference("Commitment", 1024), "budget": budget,
    });
    let reveal = |bytes| {
        serde_json::json!({
            "opening": reference("Reveal", 1024), "payload": reference("EditPayload", bytes),
            "budget": budget,
        })
    };
    let ask = |path, input: serde_json::Value| reply_head_wait(path, input.to_string().as_bytes());
    assert_eq!(
        ask("/v1/work/commit", commit),
        (Duration::from_secs(95), Code::FilingUnconfirmed)
    );
    assert_eq!(
        ask("/v1/work/reveal", reveal(10_000_000)),
        (Duration::from_secs(140), Code::FilingUnconfirmed)
    );
    assert_eq!(
        ask("/v1/work/reveal", reveal(u64::MAX)),
        (Duration::from_secs(250), Code::FilingUnconfirmed)
    );
    assert_eq!(
        reply_head_wait("/v1/node/status", b"{}"),
        (HEAD_TIMEOUT, Code::Unavailable)
    );
}

/// A slow archive check still answers within the sampler's deadline, while
/// an ordinary read gives up after its five-second reply head wait.
#[tokio::test]
async fn archive_check_reply_head_waits_for_the_sampler_deadline() {
    assert_eq!(
        reply_head_wait("/v1/archive/check", b"{}"),
        (crate::local::sampler::DEADLINE, Code::Unavailable)
    );
    let slow = HEAD_TIMEOUT + Duration::from_secs(1);
    assert!(slow < crate::local::sampler::DEADLINE);
    let exchange = |path: &'static str| async move {
        let (client, mut server) = duplex(8192);
        let answer = async {
            let mut reader = BufReader::new(&mut server);
            let request = read_head(&mut reader).await.unwrap();
            let length = http::json_length(&request.headers).unwrap();
            let mut body = (&mut reader).take(length as u64);
            tokio::io::copy(&mut body, &mut tokio::io::sink())
                .await
                .unwrap();
            tokio::time::sleep(slow).await;
            let reply = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nCache-Control: no-store\r\nContent-Length: 2\r\n\r\n{}";
            allow_peer_close(server.write_all(reply.as_bytes()).await);
        };
        let request = super::exchange_at(client, "localhost", path, OTHER, b"{}");
        tokio::join!(answer, request).1
    };
    let (check, status) = tokio::join!(exchange("/v1/archive/check"), exchange("/v1/node/status"));
    assert_eq!(check.unwrap().body, b"{}");
    assert!(matches!(status, Err(Failure::Interface(Code::Unavailable))));
}

#[tokio::test]
async fn request_head_body_and_reply_write_have_independent_deadlines() {
    assert_eq!(HEAD_TIMEOUT, Duration::from_secs(5));
    assert_eq!(BODY_TIMEOUT, Duration::from_secs(15));
    assert_eq!(WRITE_TIMEOUT, Duration::from_secs(15));
    let rig = Rig::new();
    let (silent, head_server) = duplex(8192);
    let (mut partial, body_server) = duplex(8192);
    let (mut read_blocked, mut reply_server) = duplex(512);
    reply_server.write_all(&[0; 512]).await.unwrap();
    let head = async {
        let _silent = silent;
        let start = Instant::now();
        serve_connection(
            &rig.admission,
            head_server,
            "localhost",
            None,
            Ok(None),
            Ok(()),
        )
        .await;
        assert!(start.elapsed() >= HEAD_TIMEOUT);
    };
    let body = async {
        let request = post(ATTACH, "localhost", OTHER, ATTACH_BODY);
        partial
            .write_all(&request[..request.len() - 1])
            .await
            .unwrap();
        let start = Instant::now();
        serve_connection(
            &rig.admission,
            body_server,
            "localhost",
            None,
            Ok(None),
            Ok(()),
        )
        .await;
        assert!(start.elapsed() >= BODY_TIMEOUT);
        let mut bytes = Vec::new();
        partial.read_to_end(&mut bytes).await.unwrap();
        assert!(bytes.is_empty());
    };
    let write = async {
        let request = post(ATTACH, "wrong", OTHER, ATTACH_BODY);
        let feed = async {
            allow_peer_close(read_blocked.write_all(&request).await);
        };
        let serve = async {
            let start = Instant::now();
            serve_connection(
                &rig.admission,
                reply_server,
                "localhost",
                None,
                Ok(None),
                Ok(()),
            )
            .await;
            assert!(start.elapsed() >= WRITE_TIMEOUT);
        };
        tokio::join!(feed, serve);
    };
    timeout(WRITE_TIMEOUT + HEAD_TIMEOUT, async {
        tokio::join!(head, body, write)
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn closed_filing_reply_inside_a_line_is_unconfirmed() {
    // The daemon may close after the filing is durable, also
    // inside the status line or a header. A complete line with a bare LF and
    // an exhausted head limit stay malformed replies.
    let id = "11".repeat(32);
    let body = serde_json::json!({
        "commit": {"type": "Commitment", "id": id, "bytes": "1024"},
        "budget": {"account": id, "key_id": 0, "fee_cap": "0", "spend_cap": "0",
            "expiry": "10", "requests": 1},
    })
    .to_string();
    let long = format!("HTTP/1.1 200 OK\r\nX-Fill: {}", "a".repeat(HEAD_BYTES));
    for (wire, close, unconfirmed) in [
        (&b""[..], true, true),
        (b"HTTP/1.1 200 O", true, true),
        (b"HTTP/1.1 200 OK\r", true, true),
        (b"HTTP/1.1 200 OK\r\nContent-Ty", true, true),
        (
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n",
            true,
            true,
        ),
        (b"HTTP/1.1 200 OK\n", true, false),
        (
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\n",
            true,
            false,
        ),
        (long.as_bytes(), false, false),
    ] {
        let (client, mut server) = duplex(8192);
        let write = async {
            let mut reader = BufReader::new(&mut server);
            let request = read_head(&mut reader).await.unwrap();
            let length = http::json_length(&request.headers).unwrap();
            let mut input = (&mut reader).take(length as u64);
            tokio::io::copy(&mut input, &mut tokio::io::sink())
                .await
                .unwrap();
            allow_peer_close(server.write_all(wire).await);
            (!close).then_some(server)
        };
        let request = super::exchange_at(
            client,
            "localhost",
            "/v1/work/commit",
            OTHER,
            body.as_bytes(),
        );
        let (_open, reply) = tokio::join!(write, request);
        let text = String::from_utf8_lossy(&wire[..wire.len().min(60)]).into_owned();
        match reply {
            Err(Failure::Interface(Code::FilingUnconfirmed)) => {
                assert!(unconfirmed, "{text}");
            }
            Err(_) => assert!(!unconfirmed, "{text}"),
            Ok(_) => panic!("accepted a broken reply {text}"),
        }
    }
}

#[tokio::test]
async fn every_local_post_refuses_oversized_input_before_reading_the_body() {
    use crate::local::{bindings::Binding, manifest::entries::CONTROLS};

    let rig = Rig::new();
    let paths = Binding::Http
        .operations()
        .map(|(path, _)| path)
        .chain(CONTROLS.iter().map(|row| row.path.to_owned()));
    for path in paths {
        for transport in [Transport::Tcp, Transport::Unix] {
            let host = rig.host(transport);
            // Send only the head. No route should wait for this body or
            // allocate it before returning the small error envelope.
            let wire = format!(
                "POST {path} HTTP/1.1\r\nHost: {host}\r\nAccept: application/json\r\nContent-Type: application/json\r\nContent-Length: 16777217\r\nAuthorization: Bearer {OTHER}\r\n\r\n"
            );
            let reply = rig.exchange(transport, wire.as_bytes()).await;
            assert!(reply.len() < 1024, "{path}");
            error(&reply, 413, Code::TooLarge, &[OTHER]);
        }
    }
    assert_eq!(rig.starts(), 0);
}
