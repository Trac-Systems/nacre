use std::fs;

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use nacre_replay::Stage;
use nacre_store::{Patch, Release};
use serde_json::{Value, json};

use super::{
    Clients, Fixture,
    checked_archive::{bundle, publish},
    clients::Identity,
    error,
    fixture::{atomic_write, copy_tokenizer, hash_text, write_node_definition},
    foreground::start,
};

const CLI_GRANT: &[&str] = &[
    "chain/head",
    "jobs/read",
    "jobs/status",
    "model/patch",
    "model/release",
];
const SCOPE: &[&str] = &["jobs/read", "jobs/status", "model/patch", "model/release"];

fn job(reply: &Value) -> &str {
    assert_eq!(reply["ok"], true, "{reply}");
    let id = reply["data"]["job_id"].as_str().unwrap();
    assert_eq!(id.len(), 64);
    id
}

fn bytes(reply: &Value) -> Vec<u8> {
    assert_eq!(reply["ok"], true, "{reply}");
    URL_SAFE_NO_PAD
        .decode(reply["data"].as_str().unwrap())
        .unwrap()
}

fn checked_output(
    clients: &mut Clients<'_, '_>,
    operation: &str,
    flags: &[&str],
    input: &Value,
    kind: &str,
) -> Vec<u8> {
    let [unix, tcp] = clients.http_jobs(operation, input);
    let cli = clients.cli(operation, flags, 0);
    let mcp = clients.tool(operation, input);
    let mut statuses = [
        clients.http_status(&unix),
        clients.http_status(&tcp),
        clients.cli_status(job(&cli)),
        clients.mcp_status(job(&mcp)),
    ];
    for (status, id) in statuses
        .iter_mut()
        .zip([unix.as_str(), tcp.as_str(), job(&cli), job(&mcp)])
    {
        assert_eq!(status["data"]["state"], "complete", "{status}");
        assert_eq!(status["data"]["job_id"], id);
        assert_eq!(status["data"]["result"]["type"], "Artifact");
        status["data"].as_object_mut().unwrap().remove("job_id");
    }
    assert!(statuses.iter().all(|status| status == &statuses[0]));
    let read = |id| json!({"id":id,"length":1048576,"offset":"0"});
    let descriptor_id = statuses[0]["data"]["result"]["id"].as_str().unwrap();
    let descriptor = clients.same(
        "jobs/read",
        &[
            "--id",
            descriptor_id,
            "--length",
            "1048576",
            "--offset",
            "0",
        ],
        read(descriptor_id),
    );
    let descriptor: Value = serde_json::from_slice(&bytes(&descriptor)).unwrap();
    assert_eq!(descriptor["kind"], kind);
    let id = descriptor["digest"].as_str().unwrap();
    let result = clients.same(
        "jobs/read",
        &["--id", id, "--length", "1048576", "--offset", "0"],
        read(id),
    );
    let raw = bytes(&result);
    assert_eq!(descriptor["bytes"], raw.len().to_string());
    raw
}

pub(super) fn run(fixture: &Fixture<'_>) {
    let data = fixture.data();
    let genesis = write_node_definition(&data);
    copy_tokenizer(&data);
    let head = publish(&data, &bundle(&genesis), Stage::MainOne, 1..=2);
    fixture.grants(CLI_GRANT, SCOPE);
    let (_node, endpoints) = start(fixture, head).expect("foreground node in loopback sandbox");
    let mut clients = Clients::new(fixture, endpoints, SCOPE);
    let publications = data.join("model-publications");
    let release_input = json!({"source":{"height":"2"},"previous":{"height":"1"},"publish":true});
    let patch_input = json!({"from":{"height":"1"},"to":{"height":"2"},"publish":true});
    let release_flags = ["--source", "2", "--previous", "1", "--publish", "true"];
    let patch_flags = ["--from", "1", "--to", "2", "--publish", "true"];
    let denied = error("permission-denied");
    for (operation, flags, input) in [
        ("model/release", &release_flags, &release_input),
        ("model/patch", &patch_flags, &patch_input),
    ] {
        assert_eq!(clients.http(operation, input, 403), denied);
        assert_eq!(clients.cli(operation, flags, 3), denied);
        assert_eq!(clients.tool(operation, input), denied);
    }
    assert!(!publications.exists());

    // Building alone needs the operation grant. The result remains in the job store.
    let release_one = checked_output(
        &mut clients,
        "model/release",
        &["--source", "1", "--publish", "false"],
        &json!({"source":{"height":"1"},"publish":false}),
        "Release",
    );
    assert!(!publications.exists());
    let release_one = Release::decode(&release_one).unwrap();
    let policy = |mcp_fork| {
        json!({"version":1,"publishers":[
            {"principal":Identity::Cli.principal(),"client":"cli","network":head.network,"fork":head.fork},
            {"principal":Identity::Mcp.principal(),"client":"mcp","network":head.network,"fork":mcp_fork}
        ]})
    };
    let policy_path = data.join("model-publishers.json");
    atomic_write(&policy_path, policy(head.fork + 1).to_string().as_bytes()).unwrap();
    assert_eq!(clients.tool("model/release", &release_input), denied);
    atomic_write(&policy_path, policy(head.fork).to_string().as_bytes()).unwrap();

    let release_raw = checked_output(
        &mut clients,
        "model/release",
        &release_flags,
        &release_input,
        "Release",
    );
    let release_two = Release::decode(&release_raw).unwrap();
    assert_eq!(release_two.point.height, 2);
    assert_eq!(release_two.block_id, head.block_id);
    assert_eq!(release_one.point.height, 1);
    assert_eq!(release_one.point.model, release_two.point.model);
    assert_ne!(release_one.id(), release_two.id());
    assert_eq!(
        fs::read(publications.join(hash_text(release_two.id()))).unwrap(),
        release_raw
    );
    assert!(!publications.join(hash_text(release_one.id())).exists());

    let patch_raw = checked_output(
        &mut clients,
        "model/patch",
        &patch_flags,
        &patch_input,
        "Patch",
    );
    let patch = Patch::decode(&patch_raw).unwrap();
    assert_eq!(patch.source().id(), release_one.id());
    assert_eq!(patch.target().id(), release_two.id());
    assert_eq!(patch.manifest().model_hash(), release_two.point.model);
    assert!(patch.missing().is_empty());
    assert_eq!(
        fs::read(publications.join(hash_text(patch.id()))).unwrap(),
        patch_raw
    );
    assert_eq!(fs::read_dir(publications).unwrap().count(), 2);
}
