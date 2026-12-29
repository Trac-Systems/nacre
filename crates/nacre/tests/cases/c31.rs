use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    thread,
    time::{Duration, Instant},
};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use nacre_codec::Encode;
use nacre_order::node::Check;
use serde_json::{Value, json};

use super::{Case, Key};
use super::{
    Outcome,
    c22::{bind_denied, endpoints, foreground, provision, publish_first},
    c29::{attach, stop},
    c30::{Call, check_owner_rows, check_owners, envelope},
    clients::{
        Fixture,
        Transport::{Tcp, Unix},
    },
    daemon_process::STARTUP_WAIT,
    error,
    fixture::{atomic_write, hash_text},
    mcp::Session,
    text,
};

const IMPORT: &str = "jobs/import";
const LIST: &str = "jobs/list";
const SCOPED: &[&str] = &[IMPORT, LIST, "jobs/read", "jobs/status"];
const OPERATOR: &[&str] = &[IMPORT, LIST, "jobs/read", "jobs/status", "node/stop"];
const COVERAGE: &[Key<'static>] = &[Key::Operation(IMPORT)];

pub(super) const CASES: &[Case] = &[
    Case {
        name: "import_owner",
        covers: COVERAGE,
        run: import_owner,
    },
    Case {
        name: "retained_import",
        covers: COVERAGE,
        run: retained_import,
    },
    Case {
        name: "released_aliases",
        covers: &[
            Key::Alias("nacre node peer add"),
            Key::Alias("nacre wallet lock"),
            Key::Alias("nacre wallet swap-claim"),
            Key::Alias("nacre wallet swap-open"),
            Key::Alias("nacre wallet swap-refund"),
            Key::Alias("nacre wallet vesting"),
        ],
        run: released_aliases,
    },
];

fn import_owner(_: &mut Fixture<'_>, inventory: &Value) -> Outcome {
    check_owners(inventory, &[IMPORT], true);
    Outcome::Passed
}

fn snapshot(path: &Path) -> BTreeMap<PathBuf, Option<Vec<u8>>> {
    fn record(root: &Path, path: &Path, entries: &mut BTreeMap<PathBuf, Option<Vec<u8>>>) {
        let kind = fs::symlink_metadata(path).unwrap().file_type();
        if kind.is_dir() {
            entries.insert(path.to_owned(), None);
            for entry in fs::read_dir(path).unwrap() {
                record(root, &entry.unwrap().path(), entries);
            }
        } else {
            assert!(kind.is_file(), "unexpected entry {}", path.display());
            // Both stores hold a lifetime lease on their root's `writer`
            // file. Windows enforces its byte-range lock on reads. Record
            // the entry's presence and compare the bytes of all data files.
            if cfg!(windows) && path.parent() == Some(root) && path.ends_with("writer") {
                entries.insert(path.to_owned(), Some(Vec::new()));
                return;
            }
            entries.insert(path.to_owned(), Some(fs::read(path).unwrap()));
        }
    }

    let mut entries = BTreeMap::new();
    record(path, path, &mut entries);
    entries
}

fn retained_import(fixture: &mut Fixture<'_>, _: &Value) -> Outcome {
    let data = fixture.data();
    let genesis = provision(&data);
    publish_first(&data, &genesis, Check::Sample);
    const SOURCE: &str = "import-fixture-genesis";
    let source = data.join(SOURCE);
    let raw = genesis.encode_to_vec();
    atomic_write(&source, &raw).unwrap();
    let request = json!({
        "path":SOURCE,"type":"Genesis","bytes":raw.len().to_string(),
        "digest":hash_text(genesis.hash())
    });
    let valid = Call::new(IMPORT, request.clone());
    atomic_write(
        &fixture.config().join("approvals.json"),
        json!({"version":1,"data":data,"import":data}).to_string().as_bytes(),
    ).unwrap();
    fixture.grants(OPERATOR, SCOPED);
    assert_eq!(valid.cli(fixture, 2), error("unavailable"));
    let mut mcp = fixture.mcp();
    assert_eq!(valid.mcp(&mut mcp), error("unavailable"));
    mcp.close();

    let (mut child, started) = foreground(fixture, &[]);
    if bind_denied(&started) {
        assert_eq!(child.0.wait().unwrap().code(), Some(3));
        assert_eq!(fs::read(&source).unwrap(), raw);
        return Outcome::BindSkipped;
    }

    assert_eq!(started["ok"], true, "{started}");
    let bound = endpoints(&data);
    let scope = attach(fixture, &bound, OPERATOR);
    let handle = text(&scope["handle"]);
    let mut mcp = fixture.mcp();
    let mut check = |call: &Call, status, expected: &Value| {
        let exit = if status == 200 { 0 } else { 3 };
        assert_eq!(call.cli(fixture, exit), *expected);
        let reply = if status == 403 {
            call.mcp(&mut mcp)
        } else {
            call.approved_mcp(fixture, &mut mcp)
        };
        assert_eq!(reply, *expected);
        call.http(&bound, handle, status, expected);
    };

    let list = Call::new(LIST, json!({}));
    let empty = json!({"ok":true,"data":{"items":[],"next_cursor":null}});
    check(&list, 200, &empty);
    let saved = || {
        (
            snapshot(&data.join("journal")),
            snapshot(&data.join("local-objects")),
            fs::read(&source).unwrap(),
        )
    };
    let before = saved();
    assert_eq!(before.2, raw);

    // Rejected requests leave both principals without retained jobs.
    let mut invalid_kind = request.clone();
    invalid_kind["type"] = json!("Artifact");
    check(
        &Call::new(IMPORT, invalid_kind),
        400,
        &error("invalid-argument"),
    );
    let mut oversized = request.clone();
    oversized["bytes"] = json!(u64::MAX.to_string());
    check(
        &Call::new(IMPORT, oversized),
        413,
        &envelope(
            "too-large",
            "The JSON value exceeds an interface limit.",
            "Reduce the request or result size.",
        ),
    );

    let mut missing = request.clone();
    let missing_path = "import-fixture-missing";
    missing["path"] = json!(missing_path);
    assert_eq!(
        data.join(missing_path)
            .symlink_metadata()
            .unwrap_err()
            .kind(),
        std::io::ErrorKind::NotFound
    );
    check(&Call::new(IMPORT, missing), 404, &error("not-found"));
    assert_eq!(
        data.join(missing_path)
            .symlink_metadata()
            .unwrap_err()
            .kind(),
        std::io::ErrorKind::NotFound
    );

    // The full refusal envelopes have no ID. Compare the durable ledger,
    // object and job directories, and source bytes.
    check(&list, 200, &empty);
    assert_eq!(saved(), before);
    fixture.grants(&[LIST, "node/stop"], &[LIST]);
    check(&valid, 403, &error("permission-denied"));
    fixture.grants(OPERATOR, SCOPED);
    check(&list, 200, &empty);
    assert_eq!(saved(), before);

    let cli = valid.cli(fixture, 0);
    let assistant = valid.approved_mcp(fixture, &mut mcp);
    let unix = bound.post(Unix, "/v1/jobs/import", handle, &request.to_string(), 200);
    let tcp = bound.post(Tcp, "/v1/jobs/import", handle, &request.to_string(), 200);
    let ids = [cli, assistant, unix, tcp].map(|reply| {
        assert_eq!(reply["ok"], true, "{reply}");
        text(&reply["data"]["job_id"]).to_owned()
    });
    let verify = |mcp: &mut Session| {
        for (index, id) in ids.iter().enumerate() {
            let mut call = |operation, input| {
                let call = Call::new(operation, input);
                if index == 1 { call.approved_mcp(fixture, mcp) } else { call.cli(fixture, 0) }
            };
            let deadline = Instant::now() + STARTUP_WAIT;
            let result = loop {
                let reply = call("jobs/status", json!({"job_id":id}));
                match reply["data"]["state"].as_str() {
                    Some("complete") => break reply["data"]["result"].clone(),
                    Some("queued" | "running") if Instant::now() < deadline => {
                        thread::sleep(Duration::from_millis(10));
                    }
                    _ => panic!("expected completed import: {reply}"),
                }
            };
            let mut read = |id| {
                let reply = call("jobs/read", json!({"id":id,"offset":"0","length":4096}));
                URL_SAFE_NO_PAD.decode(text(&reply["data"])).unwrap()
            };
            assert_eq!(result["type"], "Artifact");
            let descriptor: Value = serde_json::from_slice(&read(text(&result["id"]))).unwrap();
            assert_eq!(descriptor["kind"], "Genesis");
            assert_eq!(descriptor["digest"], request["digest"]);
            assert_eq!(descriptor["bytes"], raw.len().to_string());
            assert_eq!(read(text(&request["digest"])), raw);
        }
    };
    verify(&mut mcp);
    mcp.close();
    stop(fixture, child);
    assert_eq!(fs::read(&source).unwrap(), raw);
    fs::remove_file(source).unwrap();

    let (child, started) = foreground(fixture, &[]);
    assert_eq!(started["ok"], true, "{started}");
    let mut mcp = fixture.mcp();
    verify(&mut mcp);
    mcp.close();
    stop(fixture, child);
    Outcome::Passed
}

fn released_aliases(fixture: &mut Fixture<'_>, inventory: &Value) -> Outcome {
    // The released synonyms are CLI spellings. MCP and HTTP expose their
    // canonical targets, with the same operation and permissions.
    let aliases = [
        ("node peer add", "node/peer-add", None),
        ("wallet swap-claim", "wallet/claim", Some((11, 33))),
        ("wallet swap-open", "wallet/hash-lock", Some((10, 121))),
        ("wallet swap-refund", "wallet/refund", Some((12, 32))),
        ("wallet vesting", "wallet/stream-open", Some((16, 104))),
        ("wallet lock", "wallet/time-lock", Some((9, 88))),
    ];
    let inventory_aliases = super::array(&inventory["data"]["registries"]["cli"]["aliases"]);
    assert_eq!(inventory_aliases.len(), aliases.len());
    for (spelling, target, _) in aliases {
        assert!(inventory_aliases.iter().any(|entry| {
            entry["spelling"] == format!("nacre {spelling}") && entry["operation"] == target
        }));
    }
    let operations = aliases.map(|(_, target, _)| target);
    check_owner_rows(inventory, &operations, true);

    let data = fixture.data();
    let genesis = provision(&data);
    let at = publish_first(&data, &genesis, Check::Sample);
    let account = hash_text([0; 32]);
    let submit = json!({
        "at":{"network":at.network,"fork":at.fork,"height":at.height.to_string(),
            "block_id":hash_text(at.block_id)},
        "sender":account,"lane":0,"nonce":"0","max_base_fee":"0","tip":"0",
        "unit_limit":"0","valid_until":"0","sponsor":null,"payer_proof":null,"memo":"",
        "budget":{"account":account,"key_id":0,"fee_cap":"0","spend_cap":"0","expiry":"0","requests":1}
    });
    let requests = aliases.map(|(spelling, target, action)| {
        let input = match action {
            Some((tag, width)) => {
                let mut wire = vec![0; width + 1];
                wire[0] = tag;
                json!({"submit":submit,"action":URL_SAFE_NO_PAD.encode(wire)})
            }
            None => json!({"key":account}),
        };
        (spelling, Call::new(target, input))
    });

    let mut operator = operations.to_vec();
    operator.push("node/stop");
    operator.sort_unstable();
    fixture.grants(&operator, &operations);
    let unavailable = error("unavailable");
    let mut mcp = fixture.mcp();
    for (spelling, call) in &requests {
        assert_eq!(
            call.cli_alias(fixture, 2, spelling),
            unavailable,
            "{spelling}"
        );
        assert_eq!(call.cli(fixture, 2), unavailable, "{spelling}");
        assert_eq!(call.mcp(&mut mcp), unavailable, "{spelling}");
    }
    mcp.close();

    let (mut child, started) = foreground(fixture, &[]);
    if bind_denied(&started) {
        assert_eq!(child.0.wait().unwrap().code(), Some(3));
        return Outcome::BindSkipped;
    }

    assert_eq!(started["ok"], true, "{started}");
    let bound = endpoints(&data);
    let mut mcp = fixture.mcp();
    let saved = || {
        (
            snapshot(&data.join("journal")),
            snapshot(&data.join("local-objects")),
        )
    };
    let before = saved();
    let assert_wallet_absent = || {
        for dir in ["wallet-pending", "sessions", "keys"] {
            assert!(!data.join(dir).try_exists().unwrap(), "{dir}");
        }
    };
    assert_wallet_absent();
    let no_session = error("human-action-required");
    let zero_key = error("invalid-argument");
    for (spelling, call) in &requests {
        let (expected, status) = if *spelling == "node peer add" {
            (&zero_key, 400)
        } else {
            (&no_session, 403)
        };
        assert_eq!(
            call.cli_alias(fixture, 3, spelling),
            *expected,
            "{spelling}"
        );
        assert_eq!(call.cli(fixture, 3), *expected, "{spelling}");
        // Check the unapproved MCP call, then review the exact request.
        // The zero key and missing session authority both fail review.
        assert_eq!(
            call.approved_mcp(fixture, &mut mcp),
            *expected,
            "{spelling}"
        );
        let scope = attach(fixture, &bound, &operator);
        let handle = text(&scope["handle"]);
        call.http_review_refusal(fixture, &bound, handle, status, expected);
        call.http(&bound, handle, status, expected);
        assert_wallet_absent();
        assert_eq!(saved(), before, "{spelling}");
    }
    mcp.close();
    stop(fixture, child);
    Outcome::Passed
}
