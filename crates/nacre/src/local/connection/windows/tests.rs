use std::{
    io,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering::Relaxed},
    },
    time::Duration,
};

use hyper::{HeaderMap, StatusCode, header};
use nacre_crypto::Net;
use nacre_host::windows::{
    capacity::{JobVisibility, MemoryBytes, MemoryMeasurement, current_process_usage},
    pipe::RENDEZVOUS_FILE,
};
use serde_json::{Value, json};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader},
    sync::oneshot,
    task::JoinHandle,
    time::timeout,
};

use super::*;
use crate::local::{
    admit::{Hosting, Policy},
    auth::{Auth, Client as ClientKind},
    client::Client,
    connection::{HEAD_BYTES, exchange, exchange_at, read_headers, read_line},
    journal::Journal,
    private,
    roots::tests::TestTree,
    units::WorkHeight,
};

const ATTACH: &str = "/v1/auth/attach";
const REVOKE: &str = "/v1/auth/revoke";
const TICKET: &str = "/v1/auth/ticket";
const EXCHANGE: &str = "/v1/auth/exchange";
const DEADLINE: Duration = Duration::from_secs(3);

struct TestPolicy;

impl Policy for TestPolicy {
    type Intent = ();
    type HumanReview = ();

    fn height(&self) -> Result<WorkHeight, Code> {
        Ok(WorkHeight::new(0))
    }
}

struct Rig {
    service: Service,
    data: Root,
    config: Root,
    _tree: TestTree,
}

struct Service {
    address: SocketAddrV4,
    token: String,
    stop: watch::Sender<bool>,
    serve: JoinHandle<io::Result<()>>,
}

impl Service {
    fn start(data: &Root, config: &Root, slots: Option<Budget>) -> Self {
        let auth = Auth::start(data, config.clone(), Net::new(7, 42).unwrap()).unwrap();
        let token = Auth::read_bootstrap(data).unwrap();
        let admission = Arc::new(Admission::new(
            auth,
            Journal::open(data).unwrap(),
            TestPolicy,
            Hosting::Standalone,
        ));
        let listeners = Listeners::bind(0, data).unwrap();
        let address = listeners.tcp_addr();
        let (stop, ending) = watch::channel(false);
        let serve = tokio::spawn(async move {
            match slots {
                Some(slots) => listeners.serve_with_budget(admission, ending, slots).await,
                None => listeners.serve_host(admission, ending).await,
            }
        });
        Self {
            address,
            token,
            stop,
            serve,
        }
    }

    async fn finish(&mut self) {
        self.stop.send_replace(true);
        timeout(Duration::from_secs(25), &mut self.serve)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    }
}

impl Rig {
    fn start(slots: Option<Budget>) -> Self {
        let tree = TestTree::new();
        let base = tree.root();
        let config = base.private_child("config", true).unwrap();
        base.private_child("data", true).unwrap();
        let data = Root::approve_data(tree.0.join("data").to_str().unwrap()).unwrap();
        assert_eq!(Auth::read_bootstrap(&data), Err(Code::MissingData));
        private::replace(&config, "grants.json", br#"{"version":1,"grants":[
            {"principal":"operator","client":"cli","network":7,"fork":42,"operations":["node/status"]},
            {"principal":"operator","client":"dashboard","network":7,"fork":42,"operations":["node/status"]}
        ]}"#).unwrap();

        let service = Service::start(&data, &config, slots);
        Self {
            service,
            data,
            config,
            _tree: tree,
        }
    }

    async fn private(&self, path: &str, bearer: &str, input: Value) -> Value {
        let stream = connect(&self.data).await.unwrap();
        let reply = exchange(stream, path, bearer, input.to_string().as_bytes())
            .await
            .unwrap();
        serde_json::from_slice(&reply.body).unwrap()
    }

    async fn tcp(&self, path: &str, bearer: &str, input: Value) -> Value {
        let stream = TcpStream::connect(self.service.address).await.unwrap();
        let reply = exchange_at(
            stream,
            &self.service.address.to_string(),
            path,
            bearer,
            input.to_string().as_bytes(),
        )
        .await
        .unwrap();
        serde_json::from_slice(&reply.body).unwrap()
    }
}

fn attach(client: &str) -> Value {
    json!({
        "principal": "operator", "client": client, "network": 7, "fork": 42,
        "operations": ["node/status"], "seconds": 28_800,
    })
}

fn code(reply: &Value, want: Code) {
    assert_eq!(reply["error"]["code"], want.as_str(), "{reply}");
}

#[tokio::test]
async fn win_pipe_attachment() {
    let mut rig = Rig::start(None);
    assert_eq!(rig.service.token.len(), 43);
    assert!(crate::local::grants::fingerprint(&rig.service.token).is_ok());

    Client::attach(&rig.data, &rig.config, ClientKind::Cli, &["node/status"], 1)
        .await
        .unwrap();
    let wrong = crate::local::grants::random_secret().unwrap();
    code(
        &rig.private(ATTACH, &wrong, attach("cli")).await,
        Code::Unauthenticated,
    );
    let mut forged = attach("cli");
    forged["principal"] = json!("impostor");
    code(
        &rig.private(ATTACH, &rig.service.token, forged).await,
        Code::PermissionDenied,
    );
    code(
        &rig.private(ATTACH, &rig.service.token, attach("mcp")).await,
        Code::PermissionDenied,
    );
    // Select a real approved subject with a different domain. The active
    // branch check still refuses it after matching the launcher subject.
    for (field, replacement) in [("network", 8), ("fork", 43)] {
        let mut wrong = attach("cli");
        wrong[field] = json!(replacement);
        private::replace(
            &rig.config,
            "cli.json",
            json!({
                "version": 1, "principal": "operator",
                "network": wrong["network"], "fork": wrong["fork"],
            })
            .to_string()
            .as_bytes(),
        )
        .unwrap();
        code(
            &rig.private(ATTACH, &rig.service.token, wrong).await,
            Code::WrongBranch,
        );
    }
    private::replace(
        &rig.config,
        "cli.json",
        br#"{"version":1,"principal":"operator","network":7,"fork":42}"#,
    )
    .unwrap();
    code(
        &rig.tcp(ATTACH, &rig.service.token, attach("cli")).await,
        Code::Unauthenticated,
    );

    for (seconds, expected) in [(0, false), (1, true), (28_800, true), (28_801, false)] {
        let mut request = attach("cli");
        request["seconds"] = json!(seconds);
        let reply = rig.private(ATTACH, &rig.service.token, request).await;
        assert_eq!(reply["ok"], expected);
        if !expected {
            code(&reply, Code::InvalidArgument);
        }
    }
    for (size, want) in [
        (0, Code::InvalidArgument),
        (256, Code::InvalidArgument),
        (257, Code::TooLarge),
    ] {
        let mut request = attach("cli");
        request["operations"] = json!(vec!["node/status"; size]);
        code(
            &rig.private(ATTACH, &rig.service.token, request).await,
            want,
        );
    }

    let issued = rig.private(ATTACH, &rig.service.token, attach("cli")).await;
    assert_eq!(issued["ok"], true);
    let handle = issued["data"]["handle"].as_str().unwrap();
    let id = issued["data"]["id"].as_str().unwrap();
    assert_eq!(
        rig.tcp(REVOKE, handle, json!({ "id": id })).await["data"]["accepted"],
        true
    );
    code(
        &rig.private(REVOKE, handle, json!({ "id": id })).await,
        Code::Unauthenticated,
    );

    let base = rig._tree.root();
    let decoy = base.private_child("decoy", true).unwrap();
    let record = private::read(&rig.data, RENDEZVOUS_FILE, 60).unwrap();
    private::replace(&decoy, RENDEZVOUS_FILE, &record).unwrap();
    let denied = connect(&decoy).await.err().expect("cross-root rendezvous");
    assert_eq!(denied.details().1, Code::PermissionDenied);

    let surviving = rig.private(ATTACH, &rig.service.token, attach("cli")).await;
    let old_handle = surviving["data"]["handle"].as_str().unwrap();
    let old_id = &surviving["data"]["id"];
    let old_bootstrap = rig.service.token.clone();
    rig.service.finish().await;
    rig.service = Service::start(&rig.data, &rig.config, None);
    assert_ne!(rig.service.token, old_bootstrap);
    code(
        &rig.private(ATTACH, &old_bootstrap, attach("cli")).await,
        Code::Unauthenticated,
    );
    code(
        &rig.private(REVOKE, old_handle, json!({"id":old_id})).await,
        Code::Unauthenticated,
    );
    assert_eq!(
        rig.private(ATTACH, &rig.service.token, attach("cli")).await["ok"],
        true
    );
    rig.service.finish().await;
}

async fn browser(
    address: SocketAddrV4,
    path: &str,
    request_headers: &str,
    input: Value,
) -> (StatusCode, HeaderMap, Value) {
    let mut stream = TcpStream::connect(address).await.unwrap();
    let bytes = input.to_string();
    let head = format!(
        "POST {path} HTTP/1.1\r\nHost: {address}\r\nContent-Type: application/json\r\nAccept: application/json\r\nContent-Length: {}\r\n{request_headers}\r\n",
        bytes.len()
    );
    stream.write_all(head.as_bytes()).await.unwrap();
    stream.write_all(bytes.as_bytes()).await.unwrap();
    read_reply(stream).await
}

async fn read_reply(stream: impl AsyncRead + AsyncWrite + Unpin) -> (StatusCode, HeaderMap, Value) {
    let mut reader = BufReader::new(stream);
    let mut line = Vec::new();
    // The head is read through the head limit, as the production client
    // reads it; the body is read from the buffered stream after it.
    let mut head = (&mut reader).take(HEAD_BYTES as u64);
    let status = read_line(&mut head, &mut line)
        .await
        .unwrap()
        .split(|byte| *byte == b' ')
        .nth(1)
        .unwrap();
    let status = StatusCode::from_bytes(status).unwrap();
    let headers = read_headers(&mut head, &mut line).await.unwrap();
    let mut body = vec![0; crate::local::http::json_length(&headers).unwrap()];
    reader.read_exact(&mut body).await.unwrap();
    (status, headers, serde_json::from_slice(&body).unwrap())
}

#[tokio::test]
async fn win_dashboard_exchange_sets_cookie_and_checks_csrf() {
    let mut rig = Rig::start(None);
    let origin = format!("http://{}", rig.service.address);
    let origin_head = format!("Origin: {origin}\r\n");
    let mut request = attach("dashboard");
    request["seconds"] = json!(28_800);
    let issued = rig.private(ATTACH, &rig.service.token, request).await;
    let handle = issued["data"]["handle"].as_str().unwrap();
    let ticket = rig
        .private(TICKET, handle, json!({ "origin": origin }))
        .await;
    let ticket = ticket["data"]["ticket"].as_str().unwrap();
    let exchange = json!({ "ticket": ticket });
    let fake_origin = format!(
        "Origin: http://localhost:{}\r\n",
        rig.service.address.port()
    );
    let (status, _, _) = browser(
        rig.service.address,
        EXCHANGE,
        &fake_origin,
        exchange.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let mixed = format!("{origin_head}Authorization: Bearer {handle}\r\n");
    let (status, _, _) = browser(rig.service.address, EXCHANGE, &mixed, exchange.clone()).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, headers, session) = browser(
        rig.service.address,
        EXCHANGE,
        &origin_head,
        exchange.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let cookie = headers[header::SET_COOKIE].to_str().unwrap();
    let (session_cookie, attributes) = cookie.split_once("; ").unwrap();
    let age = attributes
        .strip_prefix("Path=/v1/; HttpOnly; SameSite=Strict; Max-Age=")
        .unwrap();
    assert!((1..=28_800).contains(&age.parse::<u64>().unwrap()));
    let (status, _, value) = browser(rig.service.address, EXCHANGE, &origin_head, exchange).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    code(&value, Code::Unauthenticated);

    let session_id = &session["data"]["id"];
    let csrf = session["data"]["csrf"].as_str().unwrap();
    let cookie_only = format!("{origin_head}Cookie: {session_cookie}\r\n");
    let (status, _, _) = browser(
        rig.service.address,
        REVOKE,
        &cookie_only,
        json!({"id":session_id}),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let bearer = session_cookie.strip_prefix("nacre_session=").unwrap();
    code(
        &rig.tcp(REVOKE, bearer, json!({"id":session_id})).await,
        Code::Unauthenticated,
    );
    let with_csrf = format!("{cookie_only}X-Nacre-CSRF: {csrf}\r\n");
    let (status, _, value) = browser(
        rig.service.address,
        REVOKE,
        &with_csrf,
        json!({"id":session_id}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(value["data"]["accepted"], true);
    let (status, _, _) = browser(
        rig.service.address,
        REVOKE,
        &with_csrf,
        json!({"id":session_id}),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    rig.service.finish().await;
}

fn supplied_memory(bytes: u64) -> MemoryMeasurement {
    MemoryMeasurement {
        bytes: MemoryBytes {
            physical: bytes,
            commit: bytes,
            address_space: bytes,
        },
        jobs: JobVisibility::Complete,
    }
}

#[test]
fn win_admission_measures_transport_handles_and_memory() {
    let tree = TestTree::new();
    let root = tree.root();
    let pipe = ApiListener::bind().unwrap();
    let handles = pipe.demand().handles;
    assert!(handles > 1);
    let baseline = current_process_usage().unwrap().handles;
    let held = probe_handles(root.directory().handle(), handles).unwrap();
    let peak = current_process_usage().unwrap().handles;
    assert_eq!(peak - baseline, handles);
    drop(held);
    assert_eq!(current_process_usage().unwrap().handles, baseline);
    let mut credit = handles - 1;
    let shortage = probe_handles_with(handles, || {
        credit = credit
            .checked_sub(1)
            .ok_or_else(|| io::Error::from_raw_os_error(1450))?;
        root.directory().handle().try_clone_to_owned()
    })
    .unwrap_err();
    assert!(retryable_pipe_error(&shortage));
    assert_eq!(current_process_usage().unwrap().handles, baseline);
    assert_eq!(
        probe_handles(root.directory().handle(), handles)
            .unwrap()
            .len(),
        handles as usize
    );

    let slot = CONNECTION_BYTES as u64;
    let memory = Arc::new(AtomicU64::new(slot - 1));
    let supply = Arc::clone(&memory);
    let budget = application_budget(move || Ok(supplied_memory(supply.load(Relaxed))));
    assert_eq!(
        reserve_slot(&budget).err().unwrap().code(),
        Code::LimitExceeded
    );
    for share in [slot, slot + 1, 16 * slot - 1, 16 * slot] {
        memory.store(share, Relaxed);
        let first = reserve_slot(&budget).unwrap();
        let second = reserve_slot(&budget);
        assert_eq!(second.is_ok(), share == 16 * slot);
        drop((first, second));
    }
    let unknown = application_budget(|| Err(io::Error::from_raw_os_error(5)));
    assert!(
        matches!(reserve_slot(&unknown), Err(CapacityError::Measurement(error)) if error.raw_os_error() == Some(5))
    );
}

#[tokio::test]
async fn win_accept_recovery() {
    const CONCURRENT: u64 = 20;
    let slot = CONNECTION_BYTES as u64;
    let memory = Arc::new(AtomicU64::new(slot - 1));
    let supplied = Arc::clone(&memory);
    let budget = application_budget(move || {
        let mut sample = memory_measurement()?;
        let limit = supplied.load(Relaxed);
        sample.bytes.physical = sample.bytes.physical.min(limit);
        sample.bytes.commit = sample.bytes.commit.min(limit);
        sample.bytes.address_space = sample.bytes.address_space.min(limit);
        Ok(sample)
    });
    let observed = memory_measurement().unwrap().bytes;
    let required = 8 * CONCURRENT * slot;
    assert!(
        observed
            .physical
            .min(observed.commit)
            .min(observed.address_space)
            >= required,
        "win_accept_recovery requires {required} bytes of native memory headroom for {CONCURRENT} slots: {observed:?}"
    );
    let mut rig = Rig::start(Some(budget));
    code(
        &rig.private(ATTACH, &rig.service.token, attach("cli")).await,
        Code::LimitExceeded,
    );

    // In Winsock the backlog is a hint. Exercise the configured transition
    // on actual sockets while no HTTP connection can be admitted.
    let mut waiting = Vec::new();
    for count in [TCP_BACKLOG - 1, TCP_BACKLOG, TCP_BACKLOG + 1] {
        while waiting.len() < count as usize {
            match timeout(
                Duration::from_millis(100),
                TcpStream::connect(rig.service.address),
            )
            .await
            {
                Ok(Ok(stream)) => waiting.push(stream),
                _ => break,
            }
        }
        eprintln!("backlog probe at {count}: {} handshakes", waiting.len());
    }
    assert!(!waiting.is_empty());
    drop(waiting);

    memory.store(required, Relaxed);
    let mut open = Vec::new();
    for _ in 0..17 {
        let mut stream = TcpStream::connect(rig.service.address).await.unwrap();
        stream
            .write_all(b"POST /v1/auth/attach HTTP/1.1\r\n")
            .await
            .unwrap();
        open.push(stream);
    }
    let accepted = timeout(DEADLINE, rig.tcp(ATTACH, &rig.service.token, attach("cli")))
        .await
        .expect("admit another TCP connection while 17 heads are pending");
    code(&accepted, Code::Unauthenticated);
    assert_eq!(
        rig.private(ATTACH, &rig.service.token, attach("cli")).await["ok"],
        true
    );
    drop(open);

    memory.store(slot - 1, Relaxed);
    code(
        &rig.private(ATTACH, &rig.service.token, attach("cli")).await,
        Code::LimitExceeded,
    );
    memory.store(required, Relaxed);
    assert_eq!(
        rig.private(ATTACH, &rig.service.token, attach("cli")).await["ok"],
        true
    );
    rig.service.finish().await;
}

#[tokio::test]
async fn win_one_pipe_read_survives_cancellation() {
    let tree = TestTree::new();
    let data = tree.root();
    let directory = data.private_directory().unwrap();
    let mut pipe = ApiListener::bind().unwrap();
    pipe.publish(
        &directory,
        &Lease::try_acquire_writer(&directory).unwrap().unwrap(),
    )
    .unwrap();
    let cancel = Arc::new(Cancellation::new().unwrap());
    let accept = PipeAccept {
        root: directory,
        budget: transport_budget(),
        cancel,
    };
    let (send, ready) = oneshot::channel();
    let native = spawn_blocking(move || {
        send.send(()).unwrap();
        accept
            .accept(&mut pipe)
            .unwrap()
            .authenticate(
                std::time::Instant::now() + HEAD_TIMEOUT,
                Some(&accept.cancel),
            )
            .unwrap()
            .into_tokio()
            .unwrap()
    });
    ready.await.unwrap();
    let mut client = connect(&data).await.unwrap();
    client.write_all(b"P").await.unwrap();
    let mut server = native.await.unwrap();
    let mut first = [0];
    server.read_exact(&mut first).await.unwrap();
    assert_eq!(&first, b"P");

    let mut rest = [0; 3];
    assert!(
        timeout(Duration::from_millis(30), server.read_exact(&mut rest))
            .await
            .is_err()
    );
    client.write_all(b"OSTbody").await.unwrap();
    timeout(DEADLINE, server.read_exact(&mut rest))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&rest, b"OST");
    let mut body = [0; 4];
    timeout(DEADLINE, server.read_exact(&mut body))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&body, b"body");
    assert_eq!(HEAD_BYTES, 16 * 1024);
    assert_eq!(ACCEPT_BACKOFF, Duration::from_millis(100));
}
