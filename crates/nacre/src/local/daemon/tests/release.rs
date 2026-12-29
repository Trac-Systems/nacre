//! Model identities, versions and differences through the daemon's Node.

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use nacre_codec::Decode;
use nacre_replay::Stage;
use nacre_store::Release;

use super::*;
use crate::local::source::release::{BLOCK, FIELDS, HISTORY, PANEL_UNAVAILABLE};

// Grant scopes list operations in strictly ascending order.
const READS: &[&str] = &[
    "jobs/page",
    "jobs/status",
    "model/diff",
    "model/info",
    "model/versions",
];

#[tokio::test]
async fn edit_outcomes_daemon() {
    use crate::local::obligations::MeasuredOutcome;
    use nacre_ledger::WalletKind;
    use nacre_order::node::Select;

    let reads = serve(
        18,
        &[
            ("operator", "cli", &["work/my-edits", "work/results"]),
            ("assistant", "mcp", &["work/results"]),
        ],
        false,
    )
    .await;
    let (_, commit) = trial_archive::first_trial_commitments();
    let id = *blake3::Hash::from_hex(commit).unwrap().as_bytes();
    let (payment, author, payer) = reads
        .admission
        .update(|_, node| {
            let pin = node.0.read(Select::Head).unwrap();
            let reg = pin.registration(id, &mut 1).unwrap().registration;
            let (_, rows) = pin.wallet_events(18).unwrap();
            let payment = rows
                .iter()
                .find(|row| row.kind == WalletKind::Author && row.id == Some(id))
                .expect("landed fixture commitment must have an author payment")
                .amount;
            (payment, reg.author, reg.payer)
        })
        .unwrap();
    assert!(payment > 0);
    let grant = |principal, account| {
        reads
            .admission
            .update(|_, node| {
                let root = node.2.create_dir("training").unwrap();
                let work = [1u8; 32];
                let filing = [2u8; 32];
                private::replace(
                    &root,
                    "policy.json",
                    &serde_json::to_vec(&json!({
                        "version": 1,
                        "payout": null,
                        "grants": [{
                            "principal": principal,
                            "network": reads.head.network,
                            "fork": reads.head.fork,
                            "account": account,
                            "work": work,
                            "filing": filing,
                            "requests": 3,
                            "expiry": 100,
                            "fees": 100,
                            "device_millis": 100
                        }]
                    }))
                    .unwrap(),
                )
                .unwrap();
                node.13 = crate::local::training_host::TrainingHost::open(&node.2).unwrap();
            })
            .unwrap();
    };
    grant("operator", author);
    let edits = reads
        .data("work/my-edits", json!({"account": hex(author)}))
        .await;
    assert!(
        edits["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|item| item["id"] == commit)
    );
    let operation = "work/results";
    assert!(
        !reads.data(operation, json!({"commit": commit})).await["items"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    let record = |measured| {
        reads
            .admission
            .update(|_, node| {
                let pin = node.0.read(Select::Head).unwrap();
                let registration = pin.registration(id, &mut 1).unwrap();
                let at = registration.registered_at.into();
                node.5
                    .write_edit_outcome_fixture("operator", id, at, measured);
            })
            .unwrap();
    };
    record(None);
    let first = reads
        .data(operation, json!({"commit":commit, "limit":1}))
        .await;
    let cursor = first["next_cursor"].clone();
    let page = reads.data(operation, json!({"commit":commit})).await;
    let metric = |page: &serde_json::Value, name| {
        page["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|item| item["name"] == name)
            .unwrap_or_else(|| panic!("missing {name}"))
            .clone()
    };
    assert_eq!(metric(&page, "measured.available")["value"], "0");
    assert_eq!(
        metric(&page, "public.payment")["value"],
        payment.to_string()
    );
    assert_eq!(metric(&page, "public.gain")["at"]["height"], "18");

    record(Some(MeasuredOutcome {
        at: reads.head,
        gain: -3,
        standard_error: Some(0),
        wins: 1,
        losses: 2,
        ties: 0,
        decision: None,
    }));
    assert_eq!(
        reads
            .code(operation, json!({"commit":commit, "cursor":cursor}))
            .await,
        "stale-cursor"
    );
    let page = reads.data(operation, json!({"commit":commit})).await;
    assert_eq!(metric(&page, "measured.available")["value"], "1");
    assert_eq!(metric(&page, "measured.gain")["value"], "-3");
    assert_eq!(metric(&page, "measured.standard-error")["value"], "0");
    assert_eq!(
        metric(&page, "public.payment")["value"],
        payment.to_string()
    );
    // The assistant's MCP reads need the person's one-use decision (spec 16,
    // Admission and launch). Without a training grant even an approved read
    // is denied.
    let assistant = async |operation: &str, input: serde_json::Value| {
        super::harness::request_as_mcp(
            &reads.admission,
            &format!("/v1/{operation}"),
            &reads.handles[1],
            input.to_string().as_bytes(),
        )
        .await
    };
    let denied = assistant(operation, json!({"commit":commit})).await;
    assert_eq!(denied["error"]["code"], "permission-denied");
    assert_eq!(
        reads
            .code("work/my-edits", json!({"account":hex([0; 32])}))
            .await,
        "permission-denied"
    );
    grant("assistant", payer);
    let public = assistant(operation, json!({"commit":commit})).await;
    assert_eq!(public["ok"], true);
    assert_eq!(metric(&public["data"], "measured.available")["value"], "0");
    assert_eq!(
        metric(&public["data"], "public.payment")["value"],
        payment.to_string()
    );
}

pub(super) struct Reads {
    pub(super) admission: Arc<Admission<Node>>,
    pub(super) allowed: String,
    pub(super) denied: String,
    pub(super) handles: Vec<String>,
    pub(super) head: At,
    pub(super) data: std::path::PathBuf,
    pub(super) _tree: TempTree,
}

impl Reads {
    pub(super) async fn post(
        &self,
        operation: &str,
        input: serde_json::Value,
    ) -> serde_json::Value {
        self.post_as(&self.allowed, operation, input).await
    }

    pub(super) async fn post_as(
        &self,
        handle: &str,
        operation: &str,
        input: serde_json::Value,
    ) -> serde_json::Value {
        request(
            &self.admission,
            &format!("/v1/{operation}"),
            handle,
            input.to_string().as_bytes(),
        )
        .await
    }

    pub(super) async fn data(
        &self,
        operation: &str,
        input: serde_json::Value,
    ) -> serde_json::Value {
        let reply = self.post(operation, input).await;
        assert_eq!(reply["ok"], true, "{operation}: {reply}");
        reply["data"].clone()
    }

    pub(super) async fn code(&self, operation: &str, input: serde_json::Value) -> String {
        let reply = self.post(operation, input).await;
        assert_eq!(reply["ok"], false, "{operation}: {reply}");
        reply["error"]["code"].as_str().unwrap().to_owned()
    }
}

/// The test network main branch through the first landing at 18, served by the
/// daemon's own Node on an approved root. One principal holds the reads.
pub(super) async fn reads(heights: u64, operations: &[&str]) -> Reads {
    serve(
        heights,
        &[
            ("operator", "cli", operations),
            ("assistant", "mcp", &["chain/head"]),
        ],
        false,
    )
    .await
}

/// Serve the main branch through `heights` with one attached handle per
/// principal, in order. With `import` the data root is also the approved
/// import root.
pub(super) async fn serve(
    heights: u64,
    principals: &[(&str, &str, &[&str])],
    import: bool,
) -> Reads {
    let (tree, launcher) = fixture();
    let path = launcher.data_path().to_owned();
    copy_tokenizer(&path);
    let launcher = if import {
        private::replace(
            launcher.config(),
            "approvals.json",
            json!({"version":1,"data":path,"import":path})
                .to_string()
                .as_bytes(),
        )
        .unwrap();
        Launcher::from_config(launcher.config(), &path).unwrap()
    } else {
        launcher
    };
    let data = launcher.root(RootKind::Data).unwrap();
    let (definition, ..) = local_definition(data).unwrap();
    let bundle = trial_archive::bundle(&definition.genesis);
    let head = trial_archive::publish(&path, &bundle, Stage::MainOne, 1..=heights);
    let grants: Vec<_> = principals
        .iter()
        .map(|(principal, client, operations)| {
            json!({"client":client,"principal":principal,"network":head.network,"fork":0,
                   "operations":operations})
        })
        .collect();
    private::replace(
        launcher.config(),
        "grants.json",
        json!({"version":1,"grants":grants}).to_string().as_bytes(),
    )
    .unwrap();
    let options = Options::from_fields(&object([])).unwrap();
    let (node, lock) = open(&launcher, &options, &Headroom(u128::MAX)).unwrap();
    let net = Net::new(head.network, head.fork).unwrap();
    let auth = Auth::start_locked(data, launcher.config().clone(), net, lock).unwrap();
    let admission = Arc::new(Admission::new(
        auth,
        Journal::open(data).unwrap(),
        node,
        Hosting::Standalone,
    ));
    let bootstrap = launcher.bootstrap_token().unwrap();
    let mut handles = Vec::new();
    for (principal, client, scope) in principals {
        // The host selects the subject when a client has several grants.
        let selection = json!({"version":1,"principal":principal,
                               "network":head.network,"fork":0});
        private::replace(
            launcher.config(),
            &format!("{client}.json"),
            selection.to_string().as_bytes(),
        )
        .unwrap();
        let attach = json!({"principal":principal,"client":client,"network":head.network,
                            "fork":0,"operations":scope,"seconds":600});
        let reply = request(
            &admission,
            "/v1/auth/attach",
            &bootstrap,
            attach.to_string().as_bytes(),
        )
        .await;
        let handle = reply["data"]["handle"].as_str();
        handles.push(handle.unwrap_or_else(|| panic!("{reply}")).to_owned());
    }
    Reads {
        admission,
        allowed: handles[0].clone(),
        denied: handles[1].clone(),
        handles,
        head,
        data: path,
        _tree: tree,
    }
}

fn release(value: &serde_json::Value) -> Release {
    Release::decode(&URL_SAFE_NO_PAD.decode(value.as_str().unwrap()).unwrap()).unwrap()
}

fn height(height: u64) -> serde_json::Value {
    json!({"height":height.to_string()})
}

fn hex(bytes: [u8; 32]) -> String {
    blake3::Hash::from_bytes(bytes).to_hex().to_string()
}

pub(super) fn point(at: At) -> serde_json::Value {
    json!({"network":at.network,"fork":at.fork,"height":at.height.to_string(),
           "block_id":hex(at.block_id)})
}

async fn entries(reads: &Reads, input: serde_json::Value) -> Vec<serde_json::Value> {
    let job = reads.data("model/diff", input).await;
    let job = job["job_id"].as_str().unwrap().to_owned();
    let status = reads.data("jobs/status", json!({"job_id":job})).await;
    assert_eq!(status["state"], "complete", "{status}");
    let mut items = Vec::new();
    let mut cursor = serde_json::Value::Null;
    loop {
        let mut input = json!({"job_id":job});
        if !cursor.is_null() {
            input["cursor"] = cursor;
        }
        let page = reads.data("jobs/page", input).await;
        items.extend(page["items"].as_array().unwrap().iter().cloned());
        cursor = page["next_cursor"].clone();
        if cursor.is_null() {
            return items;
        }
    }
}

fn kinds(items: &[serde_json::Value]) -> Vec<&str> {
    items
        .iter()
        .map(|item| item["kind"].as_str().unwrap())
        .collect()
}

#[tokio::test]
async fn node_reads_releases_and_differences() {
    let reads = reads(18, READS).await;
    let traces = trial_archive::traces();
    assert_eq!(reads.head.height, 18);
    assert!(traces.block(Stage::MainOne, 18).unwrap().improved());

    // One Release per height. The unchanged model keeps its hash at 1, 2
    // and 17 while each height has its own block, height and Release ID.
    let mut releases = Vec::new();
    for h in 0..=18 {
        let value = reads.data("model/info", json!({"source":height(h)})).await;
        let release = release(&value);
        assert_eq!(release.point.height, h);
        if h > 0 {
            assert_eq!(
                release.block_id,
                traces.block(Stage::MainOne, h).unwrap().id
            );
        }
        releases.push((value, release));
    }
    let [one, two] = [&releases[1].1, &releases[2].1];
    assert_eq!(one.point.model, two.point.model);
    assert_ne!(one.id(), two.id());
    assert_eq!(releases[17].1.point.model, one.point.model);
    assert_ne!(releases[18].1.point.model, releases[17].1.point.model);
    let head = reads
        .data("model/info", json!({"source":{"head":true}}))
        .await;
    assert_eq!(head, releases[18].0);
    let at = At::from(releases[2].1);
    let exact = json!({"source":{"at":point(at)}});
    assert_eq!(reads.data("model/info", exact).await, releases[2].0);
    let mut wrong = point(at);
    wrong["block_id"] = json!(hex([7; 32]));
    assert_eq!(
        reads
            .code("model/info", json!({"source":{"at":wrong}}))
            .await,
        "wrong-branch"
    );
    assert_eq!(
        reads.code("model/info", json!({"source":height(19)})).await,
        "not-found"
    );

    // Versions page through genesis to the selected point in height order.
    let first = reads
        .data("model/versions", json!({"source":height(3),"limit":2}))
        .await;
    assert_eq!(first["items"], json!([releases[0].0, releases[1].0]));
    let cursor = first["next_cursor"].clone();
    let second = reads
        .data(
            "model/versions",
            json!({"source":height(3),"limit":2,"cursor":cursor}),
        )
        .await;
    assert_eq!(second["items"], json!([releases[2].0, releases[3].0]));
    assert_eq!(second["next_cursor"], serde_json::Value::Null);
    assert_eq!(
        reads
            .code(
                "model/versions",
                json!({"source":height(4),"limit":2,"cursor":cursor}),
            )
            .await,
        "stale-cursor"
    );
    let all = reads
        .data(
            "model/versions",
            json!({"source":{"head":true},"limit":100}),
        )
        .await;
    let listed: Vec<_> = releases.iter().map(|(value, _)| value.clone()).collect();
    assert_eq!(all["items"], json!(listed));

    // Two unchanged heights: one block with no gain and no missing field.
    let model = hex(one.point.model);
    let unchanged = entries(&reads, json!({"from":height(1),"to":height(2)})).await;
    assert_eq!(kinds(&unchanged), [BLOCK, FIELDS, HISTORY]);
    let block = &unchanged[0];
    assert_eq!(block["at"], point(At::from(*two)));
    assert_eq!(block["id"], hex(two.block_id));
    assert_eq!(block["asset"], model);
    assert_eq!(block["amount"], "0");
    assert_eq!(block["unlock"], serde_json::Value::Null);
    assert_eq!(unchanged[1]["id"], hex(two.id()));
    assert_eq!(unchanged[1]["account"], hex(one.id()));
    assert_eq!(unchanged[1]["amount"], "0");
    assert_eq!(unchanged[2]["amount"], "0");
    let same = entries(&reads, json!({"from":height(2),"to":height(2)})).await;
    assert_eq!(kinds(&same), [FIELDS]);

    // The landing changes the model. Its gain is history measured on the
    // landing's own panel, kept apart from a requested common panel.
    let panel = hex([5; 32]);
    let landed = entries(
        &reads,
        json!({"from":height(16),"to":height(18),"common_panel":panel}),
    )
    .await;
    assert_eq!(
        kinds(&landed),
        [BLOCK, BLOCK, FIELDS, HISTORY, PANEL_UNAVAILABLE]
    );
    let gain: u128 = landed[1]["amount"].as_str().unwrap().parse().unwrap();
    assert!(gain > 0, "{landed:?}");
    assert_eq!(landed[0]["amount"], "0");
    assert_eq!(landed[1]["asset"], hex(releases[18].1.point.model));
    assert_ne!(landed[2]["amount"], "0");
    assert_eq!(landed[3]["amount"], gain.to_string());
    let header = traces.block(Stage::MainOne, 18).unwrap();
    let header = nacre_order::BlockHeader::decode_exact(
        traces
            .get(Stage::MainOne, "BlockHeader", &header.id)
            .unwrap()
            .wire(),
    )
    .unwrap();
    assert_eq!(landed[3]["id"], hex(header.pool));
    assert_eq!(landed[3]["account"], hex(header.rules));
    assert_eq!(landed[4]["id"], panel);
    assert_eq!(landed[4]["account"], model);
    assert_eq!(landed[4]["amount"], "0");
    let without = entries(&reads, json!({"from":height(16),"to":height(18)})).await;
    assert_eq!(without, landed[..4]);

    for input in [
        json!({"from":height(18),"to":height(17)}),
        json!({"from":height(1)}),
        json!({"from":height(1),"to":height(2),"common_panel":"panel"}),
    ] {
        assert_eq!(reads.code("model/diff", input).await, "invalid-argument");
    }
    for (operation, input) in [
        ("model/info", json!({"source":height(1)})),
        ("model/versions", json!({"source":height(1)})),
        ("model/diff", json!({"from":height(1),"to":height(2)})),
    ] {
        let denied = reads.post_as(&reads.denied, operation, input).await;
        assert_eq!(denied["error"]["code"], "permission-denied", "{operation}");
    }
}
