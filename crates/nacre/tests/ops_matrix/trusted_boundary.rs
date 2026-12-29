//! 14 Checkpoint and snapshot sync. `node/sync` takes a trusted boundary only
//! when a trusted local owner named that exact checkpoint, the checkpoint is
//! finalized on the selected branch and it commits the complete lookback from
//! genesis. A snapshot needs a named checkpoint at its own block, with its
//! checked State and rules. Every refusal comes before any job or state
//! change. An accepted boundary is history this node replayed, so the
//! request follows from the checked head. Interrupting it keeps the head, and
//! status claims no trusted interval.

use std::{fs, os::unix::fs::DirBuilderExt, path::Path};

use nacre_codec::{Encode, Hash, HashContext, Hasher, MerkleFrontier, VarU64, h};
use nacre_order::{
    Checkpoint,
    node::{At, Select},
};
use serde_json::{Value, json};

use super::{
    Clients, Fixture, binaries, checked_archive,
    checked_payments::short_definition,
    fixture::{atomic_write, copy_tokenizer, hash_text, write_node_definition},
    foreground::start_finalized,
};

const SYNC: &str = "node/sync";
const SCOPE: &[&str] = &[
    "jobs/cancel",
    "jobs/import",
    "jobs/status",
    "node/status",
    SYNC,
];
/// Blocks after genesis. The finality pin trails the head by 24.
const HEIGHT: u64 = 36;
const ACTIVE: &[&str] = &["queued", "running", "paused"];
const PUBLISHED: (&str, Option<&str>) = ("complete", None);

/// The checked branch, read before the daemon opens the archive.
struct Chain {
    head: At,
    finalized: u64,
    ids: Vec<Hash>,
    chainwork: Vec<u128>,
    exported: Checkpoint,
    /// SnapshotIndex at the pin, one at its parent, and one at the pin
    /// carrying the parent's State.
    snapshot: Vec<u8>,
    earlier: Vec<u8>,
    other_state: Vec<u8>,
}

fn chain(data: &Path) -> Chain {
    write_node_definition(data);
    copy_tokenizer(data);
    let (bundle, table) = short_definition(data);
    let mut node = checked_archive::open(data, &bundle, &table);
    let mut parent = node.read(Select::Head).unwrap().at().block_id;
    for _ in 0..HEIGHT {
        parent = node.stage_fixture_payment(parent, [0x51; 32]).unwrap();
    }
    node.follow([]).unwrap();
    let pin = node.read(Select::Head).unwrap();
    let head = pin.at();
    assert_eq!(head.height, HEIGHT);
    let finalized = pin.finalized().unwrap().height;
    assert!(finalized > 1 && finalized < HEIGHT, "pin {finalized}");
    let (mut ids, mut chainwork) = (Vec::new(), Vec::new());
    for height in 0..=HEIGHT {
        let at = node.read(Select::Height(height)).unwrap();
        ids.push(at.at().block_id);
        chainwork.push(at.chainwork());
    }
    let index = |height: u64, state: u64| {
        let pin = node.read(Select::Height(height)).unwrap();
        let state = node.read(Select::Height(state)).unwrap();
        let at = pin.at();
        let mut index = vec![2, 0];
        at.network.encode(&mut index);
        at.fork.encode(&mut index);
        at.height.encode(&mut index);
        at.block_id.encode(&mut index);
        state.ledger().state().encode(&mut index);
        pin.release().point.model.encode(&mut index);
        pin.header().unwrap().rules.encode(&mut index);
        // The parts root: no part is fetched for a replayed boundary.
        [0x5a; 32].encode(&mut index);
        3u64.encode(&mut index);
        index
    };
    let snapshot = index(finalized, finalized);
    let earlier = index(finalized - 1, finalized - 1);
    let other_state = index(finalized, finalized - 1);
    assert_ne!(snapshot, other_state);
    let exported = node.export_checkpoint().unwrap();
    Chain {
        head,
        finalized,
        ids,
        chainwork,
        exported,
        snapshot,
        earlier,
        other_state,
    }
}

impl Chain {
    /// The ordered root of (height, block ID) over `heights`, as 06 commits it.
    fn root(&self, heights: std::ops::RangeInclusive<u64>) -> Hash {
        let mut frontier = MerkleFrontier::new();
        for height in heights {
            let mut leaf = height.to_le_bytes().to_vec();
            leaf.extend_from_slice(&self.ids[height as usize]);
            frontier.push(&leaf).unwrap();
        }
        frontier.root()
    }

    fn checkpoint(&self, height: u64) -> Checkpoint {
        Checkpoint {
            height,
            block_id: self.ids[height as usize],
            chainwork: self.chainwork[height as usize],
            lookback_start: 0,
            lookback_root: self.root(0..=height),
            ..self.exported.clone()
        }
    }
}

fn checkpoint_id(raw: &[u8]) -> Hash {
    let mut hasher = Hasher::new(HashContext::ApiObject);
    hasher.update(&VarU64(10).encode_to_vec());
    hasher.update(b"Checkpoint");
    hasher.update(raw);
    hasher.finalize()
}

/// Import one object through both listeners, the CLI and MCP. Each principal
/// holds its own copy under the same reference.
fn import(
    clients: &mut Clients<'_, '_>,
    data: &Path,
    name: &str,
    kind: &str,
    raw: &[u8],
    (state, outcome): (&str, Option<&str>),
) -> Value {
    fs::write(data.join(name), raw).unwrap();
    let id = hash_text(if kind == "Checkpoint" {
        checkpoint_id(raw)
    } else {
        h(HashContext::SnapshotIndex, raw)
    });
    let bytes = raw.len().to_string();
    let input = json!({"path":name,"type":kind,"bytes":bytes,"digest":id});
    let settled = |job: Value| {
        assert_eq!(job["data"]["state"], state, "{name}: {job}");
        assert_eq!(job["data"]["error"].as_str(), outcome, "{name}: {job}");
    };
    for id in clients.http_jobs("jobs/import", &input) {
        settled(clients.http_status(&id));
    }
    let args = [
        "--path", name, "--type", kind, "--bytes", &bytes, "--digest", &id,
    ];
    let cli = clients.cli("jobs/import", &args, 0);
    settled(clients.cli_status(cli["data"]["job_id"].as_str().unwrap()));
    let mcp = clients.tool("jobs/import", &input);
    settled(clients.mcp_status(mcp["data"]["job_id"].as_str().unwrap()));
    json!({"type":kind,"bytes":bytes,"id":id})
}

/// The trusted local owner's decision. `None` removes it.
fn name(data: &Path, checkpoint: Option<&Value>) {
    let directory = data.join("trust");
    if !directory.exists() {
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&directory)
            .unwrap();
    }
    let path = directory.join("checkpoint.json");
    match checkpoint {
        Some(reference) => {
            let decision = json!({"version":1,"source":"archive-a","checkpoint":reference["id"]});
            atomic_write(&path, decision.to_string().as_bytes()).unwrap();
        }
        None => fs::remove_file(path).unwrap(),
    }
}

fn args(input: &Value) -> Vec<String> {
    let mut args = Vec::new();
    for field in ["checkpoint", "snapshot"] {
        if let Some(value) = input.get(field) {
            args.extend([format!("--{field}"), value.to_string()]);
        }
    }
    args
}

/// Both listeners, the CLI and the stdio tool return the same refusal. The
/// HTTP helper also checks the handle without `node/sync`. The stdio tool
/// needs an approval, so its trusted review gives any other refusal.
fn refuse(clients: &mut Clients<'_, '_>, input: &Value, code: &str) {
    let status = match code {
        "human-action-required" => 403,
        "not-found" => 404,
        _ => 409,
    };
    let http = clients.http(SYNC, input, status);
    assert_eq!(http["error"]["code"], code, "{input}: {http}");
    let args = args(input);
    let args: Vec<_> = args.iter().map(String::as_str).collect();
    assert_eq!(clients.cli(SYNC, &args, 3), http, "CLI {input}");
    let reply = clients.mcp.call("nacre_node_sync", &input.to_string());
    assert_eq!(reply["isError"], true, "{reply}");
    if code == "human-action-required" {
        assert_eq!(reply["structuredContent"], http, "MCP {input}");
    } else {
        assert_eq!(
            reply["structuredContent"]["error"]["code"], "human-action-required",
            "MCP {input}"
        );
        assert_eq!(clients.tool(SYNC, input), http, "MCP review {input}");
    }
}

/// The checked points and trust fields, identical for every client.
fn checked(clients: &mut Clients<'_, '_>) -> Value {
    let status = clients.same("node/status", &[], json!({}));
    let data = &status["data"];
    let fields = [
        "head",
        "verified",
        "finalized",
        "sync",
        "checkpoint",
        "skipped",
        "claimed_work",
        "verified_work",
    ];
    fields
        .into_iter()
        .map(|field| (field.to_owned(), data[field].clone()))
        .collect::<serde_json::Map<_, _>>()
        .into()
}

fn job_state(reply: &Value) -> &str {
    assert_eq!(reply["ok"], true, "{reply}");
    reply["data"]["state"].as_str().unwrap()
}

#[test]
fn trusted_boundary() {
    let fixture = Fixture::new(binaries());
    let data = fixture.data();
    let chain = chain(&data);
    let pin = chain.finalized;
    assert_eq!(
        (
            chain.exported.height,
            chain.exported.lookback_start,
            chain.exported.lookback_root
        ),
        (pin, 0, chain.root(0..=pin)),
        "the exported checkpoint is the pin with the lookback from genesis"
    );

    atomic_write(
        &fixture.config().join("approvals.json"),
        json!({"version":1,"data":data,"import":data})
            .to_string()
            .as_bytes(),
    )
    .unwrap();
    let cli_scope: Vec<_> = ["chain/head"]
        .into_iter()
        .chain(SCOPE.iter().copied())
        .collect();
    fixture.grants(&cli_scope, SCOPE);
    let (daemon, endpoints) =
        start_finalized(&fixture, chain.head, pin).expect("loopback listeners");
    let mut clients = Clients::new(&fixture, endpoints, SCOPE);
    let before = checked(&mut clients);
    assert_eq!(before["sync"], "genesis", "{before}");
    assert_eq!(before["checkpoint"], Value::Null);
    assert_eq!(before["verified"], before["head"]);
    assert_eq!(before["finalized"]["height"], pin.to_string());
    assert_eq!(
        before["verified_work"],
        chain.chainwork[HEIGHT as usize].to_string()
    );

    let good = import(
        &mut clients,
        &data,
        "good.nbe",
        "Checkpoint",
        &chain.exported.encode_to_vec(),
        PUBLISHED,
    );
    // Above the pin and still on the checked branch.
    let unfinalized = import(
        &mut clients,
        &data,
        "unfinalized.nbe",
        "Checkpoint",
        &chain.checkpoint(pin + 1).encode_to_vec(),
        PUBLISHED,
    );
    let short = Checkpoint {
        lookback_start: 1,
        lookback_root: chain.root(1..=pin),
        ..chain.exported.clone()
    };
    let short = import(
        &mut clients,
        &data,
        "short.nbe",
        "Checkpoint",
        &short.encode_to_vec(),
        PUBLISHED,
    );
    let heavier = Checkpoint {
        chainwork: chain.exported.chainwork + 1,
        ..chain.exported.clone()
    };
    let heavier = import(
        &mut clients,
        &data,
        "heavier.nbe",
        "Checkpoint",
        &heavier.encode_to_vec(),
        PUBLISHED,
    );
    let truncated = Checkpoint {
        lookback_root: chain.root(0..=pin - 1),
        ..chain.exported.clone()
    };
    let truncated = import(
        &mut clients,
        &data,
        "truncated.nbe",
        "Checkpoint",
        &truncated.encode_to_vec(),
        PUBLISHED,
    );
    let snapshot = import(
        &mut clients,
        &data,
        "snapshot.nbe",
        "SnapshotIndex",
        &chain.snapshot,
        PUBLISHED,
    );
    let earlier = import(
        &mut clients,
        &data,
        "earlier.nbe",
        "SnapshotIndex",
        &chain.earlier,
        PUBLISHED,
    );
    let other_state = import(
        &mut clients,
        &data,
        "other-state.nbe",
        "SnapshotIndex",
        &chain.other_state,
        PUBLISHED,
    );
    // A checkpoint above the checked head never becomes a local object: its
    // import waits for the branch. It cannot be named for a trusted import.
    let ahead = Checkpoint {
        height: HEIGHT + 1,
        block_id: [0x42; 32],
        lookback_root: [0x43; 32],
        ..chain.exported.clone()
    };
    let ahead = import(
        &mut clients,
        &data,
        "ahead.nbe",
        "Checkpoint",
        &ahead.encode_to_vec(),
        ("paused", None),
    );

    // Unnamed trust: no decision, a snapshot without a checkpoint, a
    // decision naming another checkpoint, an unreadable decision.
    refuse(
        &mut clients,
        &json!({"checkpoint":good}),
        "human-action-required",
    );
    name(&data, Some(&good));
    refuse(
        &mut clients,
        &json!({"snapshot":snapshot}),
        "human-action-required",
    );
    refuse(
        &mut clients,
        &json!({"checkpoint":unfinalized}),
        "human-action-required",
    );
    atomic_write(
        &data.join("trust").join("checkpoint.json"),
        json!({"version":2,"source":"archive-a","checkpoint":good["id"]})
            .to_string()
            .as_bytes(),
    )
    .unwrap();
    refuse(&mut clients, &json!({"checkpoint":good}), "unverified");
    name(&data, None);
    refuse(
        &mut clients,
        &json!({"checkpoint":good}),
        "human-action-required",
    );

    // Named but not finalized, or never imported.
    for (checkpoint, code) in [
        (&unfinalized, "unverified"),
        (&ahead, "not-found"),
        // Short or false lookback.
        (&short, "missing-data"),
        (&heavier, "unverified"),
        (&truncated, "unverified"),
    ] {
        name(&data, Some(checkpoint));
        refuse(&mut clients, &json!({"checkpoint":checkpoint}), code);
    }

    // A snapshot at another block, or with another State, at the named one.
    name(&data, Some(&good));
    for (index, code) in [(&earlier, "wrong-branch"), (&other_state, "unverified")] {
        refuse(
            &mut clients,
            &json!({"checkpoint":good,"snapshot":index}),
            code,
        );
    }
    // No refusal moved a checked point, started a job or claimed trust.
    assert_eq!(checked(&mut clients), before);

    // Accepted: the named, finalized boundary with its snapshot lies in
    // history this node replayed. The CLI principal's request follows from
    // the checked head. One follow job runs per daemon, so the MCP
    // principal is busy meanwhile.
    let input = json!({"checkpoint":good,"snapshot":snapshot});
    let started = clients.http(SYNC, &input, 200);
    let job = started["data"]["job_id"].as_str().unwrap().to_owned();
    let input_args = args(&input);
    let input_args: Vec<_> = input_args.iter().map(String::as_str).collect();
    assert_eq!(clients.cli(SYNC, &input_args, 0), started);
    let alone = json!({"checkpoint":good});
    assert_eq!(clients.http(SYNC, &alone, 200), started);
    let busy = clients.tool(SYNC, &input);
    assert_eq!(busy["error"]["code"], "busy", "{busy}");
    let running = clients.cli("jobs/status", &["--job-id", &job], 0);
    assert!(ACTIVE.contains(&job_state(&running)), "{running}");
    assert_eq!(checked(&mut clients), before);

    // Interrupt the job: kill the daemon. The restart reports the same head
    // and pin, and the job resumes without a new request.
    clients.mcp.close();
    drop(daemon);
    let (_daemon, endpoints) =
        start_finalized(&fixture, chain.head, pin).expect("loopback listeners");
    let mut clients = Clients::new(&fixture, endpoints, SCOPE);
    assert_eq!(checked(&mut clients), before);
    let resumed = clients.cli("jobs/status", &["--job-id", &job], 0);
    assert!(ACTIVE.contains(&job_state(&resumed)), "{resumed}");
    let cancelled = clients.cli("jobs/cancel", &["--job-id", &job], 0);
    assert_eq!(cancelled["ok"], true, "{cancelled}");
    let stopped = clients.cli("jobs/status", &["--job-id", &job], 0);
    assert_eq!(job_state(&stopped), "cancelled", "{stopped}");
    assert_eq!(checked(&mut clients), before);

    // The MCP principal's own request, then its cancellation.
    let own = clients.tool(SYNC, &input);
    let own = own["data"]["job_id"]
        .as_str()
        .unwrap_or_else(|| panic!("{own}"))
        .to_owned();
    assert_ne!(own, job);
    let reply = clients.tool("jobs/cancel", &json!({"job_id":own}));
    assert_eq!(reply["ok"], true, "{reply}");
    assert_eq!(checked(&mut clients), before);

    // Denied principals: neither client may name trust without the grant.
    clients.refused(&[(SYNC, &input_args, input.clone())]);
    clients.mcp.close();
}
