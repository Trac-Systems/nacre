use std::{
    fs::{self, File},
    net::{Ipv4Addr, SocketAddrV4},
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
    process::Stdio,
    thread,
    time::{Duration, Instant},
};

use nacre_codec::{Encode, HashContext, ListProof, VarU64, h};
use nacre_order::node::{At, Select, SnapshotIndex};
use nacre_rules::{GenesisBundle, ParameterTable};
use rustix::process::{Pid, Signal, kill_process};
use serde_json::{Value, json};

use super::{
    Clients, Fixture, binaries, checked_archive,
    checked_payments::short_definition,
    clients::Endpoints,
    daemon_process::STARTUP_WAIT,
    error,
    fixture::{atomic_write, copy_tokenizer, hash_text, write_node_definition},
    foreground::{Foreground, point, start_finalized},
    matrix::stable,
    mcp::Session,
};

const ARCHIVE: &str = r#"{"kind":"archive"}"#;
const SCOPE: &[&str] = &["chain/head", "node/status", "node/stop"];
const FIRST: &str = "chain/00000000000000000001.nbe";
const MAGIC: &[u8] = b"NACRE-LOCAL-SNAPSHOT-1\0";

fn chain(data: &Path, bundle: &GenesisBundle, table: &ParameterTable) -> (At, At) {
    let mut node = checked_archive::open(data, bundle, table);
    let mut parent = node.read(Select::Head).unwrap().at().block_id;
    for _ in 0..27 {
        parent = node.stage_fixture_payment(parent, [0x51; 32]).unwrap();
    }
    node.follow([]).unwrap();
    let pin = node.read(Select::Head).unwrap();
    (pin.at(), pin.finalized().unwrap())
}

fn path(data: &Path, at: At) -> PathBuf {
    data.join("snapshots")
        .join(format!("{:020}-{}.nbe", at.height, hash_text(at.block_id)))
}

fn duty(fixture: &Fixture<'_>, phase: &str) {
    let output = fixture
        .test_command()
        .args([
            "--exact",
            "local::daemon::tests::stop::stop_fixture_child",
            "--ignored",
        ])
        .env("NACRE_C28_SEED", phase)
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed"));
}

fn direct_archive(fixture: &Fixture<'_>) -> (Foreground, Value) {
    let mut command = fixture.cli_command();
    command
        .args(["node", "start", "--json", "--data"])
        .arg(fixture.data())
        .args(["--kind", "archive"])
        .stdout(Stdio::piped());
    let mut node = Foreground::spawn(command);
    let status: Value = serde_json::from_str(&node.startup_line()).unwrap();
    assert_eq!(status["ok"], true, "{status}");
    (node, status)
}

fn poll(read: impl Fn() -> Option<Value>) -> Value {
    let until = Instant::now() + STARTUP_WAIT;
    loop {
        if let Some(value) = read() {
            return value;
        }
        assert!(Instant::now() < until, "archive launch did not report");
        thread::sleep(Duration::from_millis(20));
    }
}

struct Launch {
    record: PathBuf,
}

impl Launch {
    fn start(fixture: &Fixture<'_>, mcp: &mut Session) -> Self {
        let approval = fixture.review("node/start", ARCHIVE, "mcp").unwrap();
        let reply =
            mcp.call_decided_with_timeout("nacre_node_start", ARCHIVE, &approval, STARTUP_WAIT);
        assert_eq!(reply["isError"], false, "{reply}");
        let id = reply["structuredContent"]["data"]["job_id"]
            .as_str()
            .unwrap();
        let jobs = fixture.data().join("launch-jobs");
        Self {
            record: jobs.join(format!("{id}.json")),
        }
    }

    fn status(&self) -> Value {
        let path = self.record.with_extension("status");
        poll(|| {
            let raw = fs::read_to_string(&path).ok()?;
            Some(serde_json::from_str(raw.split_once('\n')?.0).unwrap())
        })
    }

    fn record(&self) -> Value {
        serde_json::from_slice(&fs::read(&self.record).unwrap()).unwrap()
    }

    fn exited(&self, code: u64) {
        let exit = poll(|| {
            let exit = self.record()["exit"].clone();
            (!exit.is_null()).then_some(exit)
        });
        assert_eq!(exit, json!({"code":code,"signal":null}));
    }
}

impl Drop for Launch {
    fn drop(&mut self) {
        let record = self.record();
        if record["exit"].is_null()
            && let Some(pid) = record["pid"]
                .as_i64()
                .and_then(|pid| i32::try_from(pid).ok())
                .and_then(Pid::from_raw)
        {
            let _ = kill_process(pid, Signal::KILL);
        }
    }
}

/// Reassemble the local container as §4.2 wire and run the actual importer.
fn import_snapshot(data: &Path, bundle: &GenesisBundle, table: &ParameterTable, at: At) {
    let raw = fs::read(path(data, at)).unwrap();
    let (container, len) = raw.split_last_chunk::<2>().unwrap();
    let (parts, index) = container.split_at(container.len() - u16::from_le_bytes(*len) as usize);
    let mut rest = parts.strip_prefix(MAGIC).unwrap();
    assert_eq!(At::from(SnapshotIndex::read(index).unwrap().release()), at);
    let mut refs = vec![];
    let mut parts = vec![];
    while !rest.is_empty() {
        let (reference, tail) = rest.split_first_chunk::<45>().unwrap();
        let len = u32::from_le_bytes(reference[9..13].try_into().unwrap()) as usize;
        let (part, tail) = tail.split_at(len);
        refs.push(*reference);
        parts.push(part);
        rest = tail;
    }
    let id = h(HashContext::SnapshotIndex, index);
    let pages: Vec<_> = refs
        .chunks(128)
        .enumerate()
        .map(|(page, chunk)| {
            let start = (page * 128) as u64;
            let mut out = vec![1, 0];
            id.encode(&mut out);
            start.encode(&mut out);
            VarU64(chunk.len() as u64).encode(&mut out);
            for (offset, reference) in chunk.iter().enumerate() {
                out.extend_from_slice(reference);
                ListProof::build(&refs, start + offset as u64)
                    .unwrap()
                    .encode(&mut out);
            }
            out
        })
        .collect();
    let pages: Vec<_> = pages.iter().map(Vec::as_slice).collect();
    let mut node = checked_archive::open(data, bundle, table);
    let head = node.read(Select::Head).unwrap().at();
    node.import_snapshot(index, &pages, &parts, Vec::new())
        .unwrap();
    assert_eq!(node.read(Select::Head).unwrap().at(), head);
}

fn seed_snapshots(
    data: &Path,
    bundle: &GenesisBundle,
    table: &ParameterTable,
    heights: [u64; 3],
) -> [PathBuf; 3] {
    fs::DirBuilder::new()
        .mode(0o700)
        .create(data.join("snapshots"))
        .unwrap();
    let node = checked_archive::open(data, bundle, table);
    heights.map(|height| {
        let pin = node.read(Select::Height(height)).unwrap();
        let mut raw = MAGIC.to_vec();
        let index = pin
            .write_snapshot(|reference, part| {
                raw.extend_from_slice(reference);
                raw.extend_from_slice(part);
                Ok(())
            })
            .unwrap();
        raw.extend_from_slice(&index);
        u16::try_from(index.len()).unwrap().encode(&mut raw);
        let path = path(data, pin.at());
        atomic_write(&path, &raw).unwrap();
        path
    })
}

#[test]
fn promote_archive() {
    let fixture = Fixture::new(binaries());
    let data = fixture.data();
    write_node_definition(&data);
    copy_tokenizer(&data);
    let (bundle, table) = short_definition(&data);
    fixture.grants(SCOPE, SCOPE);

    let (head, finalized) = chain(&data, &bundle, &table);
    duty(&fixture, "prepare");
    assert!(finalized.height > 1 && finalized.height < head.height);
    let published = path(&data, finalized);
    let [old, newer, reversible] = seed_snapshots(&data, &bundle, &table, [0, 1, head.height]);
    let reversible_bytes = fs::read(&reversible).unwrap();

    // Both obsolete snapshots survive while the node owes an exam opening.
    let (full, _) = start_finalized(&fixture, head, finalized.height).unwrap();
    assert!(old.is_file() && newer.is_file());
    drop(full);
    duty(&fixture, "settle");

    let mut mcp = fixture.mcp();
    assert_eq!(
        mcp.call("nacre_node_start", ARCHIVE)["structuredContent"],
        error("permission-denied")
    );
    atomic_write(
        &fixture.config().join("mcp-launch.json"),
        json!({"version":1,"principal":"fixture-mcp","data":data})
            .to_string()
            .as_bytes(),
    )
    .unwrap();
    let withheld = fixture.root().join("withheld");
    let first = data.join(FIRST);
    fs::rename(&first, &withheld).unwrap();
    let cli = fixture.cli_json(&["node", "start", "--kind", "archive"], 3);
    assert_eq!(cli["error"]["code"], "missing-data");
    let refused = fixture.review("node/start", ARCHIVE, "mcp").unwrap_err();
    assert_eq!(refused, cli);
    assert!(!first.exists() && !published.exists());
    let original = fs::read(&withheld).unwrap();
    fs::rename(&withheld, &first).unwrap();

    let launch = Launch::start(&fixture, &mut mcp);
    let started = launch.status();
    assert_eq!(started["ok"], true, "{started}");
    let port = fs::read_to_string(data.join("api.port"))
        .unwrap()
        .parse()
        .unwrap();
    let endpoints = Endpoints {
        tcp: SocketAddrV4::new(Ipv4Addr::LOCALHOST, port),
        unix: Endpoints::private_path(&data),
    };
    let mut clients = Clients::new(&fixture, endpoints, SCOPE);
    let status = clients.same("node/status", &[], json!({}));
    assert_eq!(stable(&status), stable(&started));
    assert_eq!(
        status["data"]["head"],
        point(head.network, head.height, head.block_id)
    );
    assert_eq!(status["data"]["sync"], "genesis");
    assert_eq!(
        status["data"]["finalized"]["height"],
        finalized.height.to_string()
    );

    clients.refused(&[("node/status", &[], json!({}))]);
    fixture.grants(SCOPE, SCOPE);
    assert_eq!(clients.tool("node/stop", &json!({}))["ok"], true);
    launch.exited(0);
    mcp.close();

    let raw = fs::read(&published).unwrap();
    let (archive, reopened) = direct_archive(&fixture);
    assert_eq!(stable(&reopened), stable(&status));
    assert_eq!(fs::read(&published).unwrap(), raw);
    assert_eq!(fixture.cli_json(&["node", "stop"], 0)["ok"], true);
    archive.wait();
    import_snapshot(&data, &bundle, &table, finalized);

    // The local container is checked on reopen, even with an intact journal.
    let mut corrupt = raw.clone();
    corrupt[MAGIC.len() + 45] ^= 1;
    fs::write(&published, &corrupt).unwrap();
    let rejected = fixture.cli_json(&["node", "start", "--kind", "archive"], 3);
    assert_eq!(rejected["error"]["code"], "unverified");
    assert_eq!(fs::read(&published).unwrap(), corrupt);
    fs::write(&published, &raw).unwrap();

    let reader = File::open(&old).unwrap();
    reader.lock_shared().unwrap();
    let (full, _) = start_finalized(&fixture, head, finalized.height).unwrap();
    assert!(old.is_file() && !newer.exists() && published.is_file());
    assert_eq!(fixture.cli_json(&["node", "stop"], 0)["ok"], true);
    full.wait();
    drop(reader);
    let (full, _) = start_finalized(&fixture, head, finalized.height).unwrap();
    assert!(!old.exists() && published.is_file());
    assert_eq!(fs::read(&first).unwrap(), original);
    assert_eq!(fs::read(&reversible).unwrap(), reversible_bytes);
    drop(full);
}
