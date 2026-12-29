use std::{fs, path::Path};

use nacre_order::node::At;
use serde_json::{Value, json};

use super::{
    binaries,
    clients::{Endpoints, Fixture, Transport, private_dirs},
    error,
    fixture::{atomic_write, copy_node_catalog, copy_tokenizer, hash_text, write_node_definition},
    foreground::{point, start},
};

fn approve(fixture: &Fixture<'_>, role: &str, path: &Path) {
    // ConPTY can draw the prompt's final space as a cursor move.
    let prompt = "Type yes to confirm. ";
    let prompt = if cfg!(windows) {
        prompt.trim_end_matches(' ')
    } else {
        prompt
    };
    let reply = fixture.terminal(
        &["approve-dir", role, path.to_str().unwrap()],
        prompt,
        "yes",
    );
    assert_eq!(reply["exit"], 0, "{reply}");
}

/// The entries of a root other than the writer's lock. A Windows writer
/// leases `grants/daemon.lease` in the data root; Unix locks the directory.
fn entries(path: &Path) -> Vec<String> {
    let mut names: Vec<_> = fs::read_dir(path)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    #[cfg(windows)]
    if let Some(index) = names.iter().position(|name| name == "grants") {
        let lease: Vec<_> = fs::read_dir(path.join("grants"))
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(lease, ["daemon.lease"]);
        names.remove(index);
    }
    names
}

fn assert_empty(path: &Path) {
    assert_eq!(entries(path), Vec::<String>::new());
}

/// Two `node/status` replies from separate reads of one daemon. `resources`
/// holds live samples of resident memory and disk in use (`LiveResources` in
/// the node/status schema), so `resident_bytes` and `disk_used_bytes` move
/// between two reads. Each reply carries both as decimal byte counts, and
/// every other field matches.
#[track_caller]
pub(super) fn same_status(found: &Value, wanted: &Value, what: &str) {
    let steady = |reply: &Value| {
        let mut reply = reply.clone();
        let resources = reply["data"]["resources"]
            .as_object_mut()
            .unwrap_or_else(|| panic!("{what}: status without resources"));
        for field in ["resident_bytes", "disk_used_bytes"] {
            let sample = resources.remove(field);
            assert!(
                sample
                    .as_ref()
                    .and_then(Value::as_str)
                    .is_some_and(|text| text
                        .parse::<u64>()
                        .is_ok_and(|bytes| bytes.to_string() == text)),
                "{what}: {field} is {sample:?}"
            );
        }
        reply
    };
    assert_eq!(steady(found), steady(wanted), "{what}");
}

/// The device and inode, or the volume serial and 128-bit file ID.
fn identity(path: &Path) -> impl PartialEq + std::fmt::Debug {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;

        let metadata = fs::metadata(path).unwrap();
        (metadata.dev(), metadata.ino())
    }
    #[cfg(windows)]
    nacre_host::windows::files::Directory::open(path)
        .unwrap()
        .identity()
}

/// Owner-only: mode 0700, or a protected owner-only DACL on Windows.
fn assert_private_dir(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        let mode = fs::metadata(path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o700, "{}", path.display());
    }
    #[cfg(windows)]
    nacre_host::windows::files::Directory::open_private(path)
        .unwrap_or_else(|error| panic!("private {}: {error}", path.display()));
}

/// A directory symlink, or on Windows a junction (no symlink right needed).
fn link_dir(link: &Path, target: &Path) {
    #[cfg(unix)]
    std::os::unix::fs::symlink(target, link).unwrap();
    #[cfg(windows)]
    {
        let output = std::process::Command::new("cmd.exe")
            .args(["/d", "/c", "mklink", "/J"])
            .arg(link)
            .arg(target)
            .output()
            .unwrap();
        assert!(output.status.success(), "create junction: {output:?}");
    }
}

fn remove_link(link: &Path) {
    #[cfg(unix)]
    fs::remove_file(link).unwrap();
    #[cfg(windows)]
    fs::remove_dir(link).unwrap();
}

fn policy(fixture: &Fixture<'_>, network: u32) {
    let grants: Vec<_> = ["cli", "mcp"]
        .into_iter()
        .flat_map(|client| {
            [
                json!({"principal":"reader","client":client,"network":network,"fork":0,
                    "operations":["node/status","node/stop"]}),
                json!({"principal":"restricted","client":client,"network":network,"fork":0,
                    "operations":["chain/head"]}),
            ]
        })
        .collect();
    atomic_write(
        &fixture.config().join("grants.json"),
        json!({"version":1,"grants":grants}).to_string().as_bytes(),
    )
    .unwrap();
}

fn select(fixture: &Fixture<'_>, network: u32, principal: &str) {
    for file in ["cli.json", "mcp.json"] {
        atomic_write(
            &fixture.config().join(file),
            json!({"version":1,"principal":principal,"network":network,"fork":0})
                .to_string()
                .as_bytes(),
        )
        .unwrap();
    }
}

fn attach(
    endpoints: &Endpoints,
    token: &str,
    network: u32,
    principal: &str,
    operation: &str,
) -> String {
    let body = json!({"principal":principal,"client":"cli","network":network,"fork":0,
        "operations":[operation],"seconds":600});
    let reply = endpoints.post(
        Transport::Unix,
        "/v1/auth/attach",
        token,
        &body.to_string(),
        200,
    );
    reply["data"]["handle"].as_str().unwrap().to_owned()
}

#[test]
fn fresh_data() {
    let fixture = Fixture::new(binaries());
    // The Unix test fixture serves local status without starting the peer
    // sidecar. A Windows node always starts the packaged one on the fixture's
    // loopback testnet, named by the test-only `test-launch-bootstrap` data file.
    #[cfg(unix)]
    assert!(
        !Path::new(fixture.cli_command().get_program())
            .with_file_name("sidecar")
            .exists()
    );
    let data = fixture.data();
    let bootstrap = fs::read(data.join("test-launch-bootstrap")).ok();
    fs::remove_dir_all(&data).unwrap();
    private_dirs(&data);
    let import = fixture.root().join("import");
    let bundle = import.join("tiny");
    private_dirs(&bundle);
    let genesis = write_node_definition(&bundle);
    copy_node_catalog(&bundle);
    copy_tokenizer(&bundle);
    let id = hash_text(genesis.hash());
    let args = ["node", "provision", "--bundle", "tiny", "--genesis", &id];

    // A legacy path-only approval and an unapproved import grant no install.
    assert_eq!(
        fixture.cli_json(&args, 3)["error"]["code"],
        "permission-denied"
    );
    approve(&fixture, "--data", &data);
    approve(&fixture, "--import", &import);
    assert_empty(&data);

    let wrong = "1".repeat(64);
    let wrong_genesis = ["node", "provision", "--bundle", "tiny", "--genesis", &wrong];
    assert_eq!(
        fixture.cli_json(&wrong_genesis, 3)["error"]["code"],
        "wrong-branch"
    );
    assert_empty(&data);

    let config = bundle.join("tokenizer/tokenizer_config.json");
    let original = fs::read(&config).unwrap();
    let mut bad = original.clone();
    bad[0] ^= 1;
    fs::write(&config, bad).unwrap();
    assert_eq!(fixture.cli_json(&args, 3)["error"]["code"], "unverified");
    assert_empty(&data);
    fs::write(config, original).unwrap();

    // A directory renamed into an approved path must still be refused.
    for path in [&data, &import] {
        let moved = path.with_extension("original");
        fs::rename(path, &moved).unwrap();
        private_dirs(path);
        assert_eq!(
            fixture.cli_json(&args, 3)["error"]["code"],
            "permission-denied"
        );
        assert_empty(path);
        fs::remove_dir(path).unwrap();
        fs::rename(moved, path).unwrap();
    }

    // A link is refused at a bound path even when it names the approved
    // directory, as Unix refuses a symlink (ELOOP).
    let linked = import.join("linked");
    link_dir(&linked, &bundle);
    let linked_member = ["node", "provision", "--bundle", "linked", "--genesis", &id];
    assert_eq!(
        fixture.cli_json(&linked_member, 3)["error"]["code"],
        "unverified"
    );
    remove_link(&linked);
    for path in [&data, &import] {
        let target = path.with_extension("target");
        fs::rename(path, &target).unwrap();
        link_dir(path, &target);
        assert_eq!(fixture.cli_json(&args, 3)["error"]["code"], "unverified");
        remove_link(path);
        fs::rename(target, path).unwrap();
    }
    assert_empty(&data);

    // Refuse even a nonempty root with no previous genesis.
    let marker = data.join("operator-file");
    fs::write(&marker, b"preserve").unwrap();
    assert_eq!(fixture.cli_json(&args, 3)["error"]["code"], "busy");
    assert_eq!(fs::read(&marker).unwrap(), b"preserve");
    fs::remove_file(marker).unwrap();

    assert_eq!(
        fixture.cli_json(&args, 0),
        json!({"ok":true,"data":{"genesis":id}})
    );
    let inputs = data.join("initial-inputs");
    let installed = identity(&inputs);
    assert_eq!(entries(&data), ["initial-inputs"]);
    for directory in [&inputs, &inputs.join("objects"), &inputs.join("tokenizer")] {
        assert_private_dir(directory);
    }
    assert_eq!(fixture.cli_json(&args, 3)["error"]["code"], "busy");
    assert_eq!(identity(&inputs), installed);
    for file in [
        "genesis.nbe",
        "parameters.nbe",
        "tokenizer/tokenizer.json",
        "tokenizer/tokenizer_config.json",
        "tokenizer/chat_template.jinja",
    ] {
        assert!(
            fs::read(inputs.join(file)).unwrap() == fs::read(bundle.join(file)).unwrap(),
            "{file}"
        );
    }
    assert_eq!(
        fs::read(inputs.join("tokenizer/TOKENIZER-LICENSE")).unwrap(),
        nacre_text::TOKENIZER_LICENSE
    );
    // The daemon must open without access to the publisher's input copy.
    fs::rename(bundle, import.join("offline")).unwrap();
    if let Some(bootstrap) = bootstrap {
        atomic_write(&data.join("test-launch-bootstrap"), &bootstrap).unwrap();
    }

    let network = genesis.network.id();
    let at = At {
        network,
        fork: 0,
        height: 0,
        block_id: genesis.hash(),
    };
    policy(&fixture, network);
    select(&fixture, network, "reader");
    let (node, endpoints) = start(&fixture, at).expect("loopback listeners");
    let token = fixture.bootstrap();
    let allowed = attach(&endpoints, &token, network, "reader", "node/status");
    select(&fixture, network, "restricted");
    let denied = attach(&endpoints, &token, network, "restricted", "chain/head");
    select(&fixture, network, "reader");
    let path = "/v1/node/status";
    let status = endpoints.post(Transport::Unix, path, &allowed, "{}", 200);
    assert_eq!(status["data"]["head"], point(network, 0, genesis.hash()));
    assert_eq!(status["data"]["head"], status["data"]["verified"]);
    assert_eq!(status["data"]["head"], status["data"]["finalized"]);
    same_status(&fixture.cli_json(&["node", "status"], 0), &status, "CLI");
    let mut mcp = fixture.mcp();
    same_status(
        &fixture
            .approved_tool(&mut mcp, "node/status", "{}")
            .unwrap()["structuredContent"],
        &status,
        "MCP",
    );
    let tools = mcp.request("tools/list", "{}");
    assert!(
        !tools["tools"]
            .as_array()
            .unwrap()
            .iter()
            .any(|tool| tool["name"] == "nacre_node_provision")
    );
    mcp.close();

    select(&fixture, network, "restricted");
    let refusal = error("permission-denied");
    for transport in [Transport::Unix, Transport::Tcp] {
        same_status(
            &endpoints.post(transport, path, &allowed, "{}", 200),
            &status,
            "listener",
        );
        assert_eq!(endpoints.post(transport, path, &denied, "{}", 403), refusal);
        assert_eq!(
            endpoints.post(transport, "/v1/node/provision", &allowed, "{}", 404)["error"]["code"],
            "not-found"
        );
    }
    assert_eq!(fixture.cli_json(&["node", "status"], 3), refusal);
    let mut mcp = fixture.mcp();
    let response: Value = mcp.call("nacre_node_status", "{}");
    assert_eq!(response["isError"], true);
    assert_eq!(response["structuredContent"], refusal);
    mcp.close();

    select(&fixture, network, "reader");
    assert_eq!(fixture.cli_json(&["node", "stop"], 0)["ok"], true);
    node.wait();
}
