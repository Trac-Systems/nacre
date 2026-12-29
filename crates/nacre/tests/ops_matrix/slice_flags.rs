use std::{collections::BTreeMap, fs, path::Path};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use nacre_codec::{Encode, HashContext, Hasher, VarU64};
use nacre_export::{Slice, read_index};
use nacre_model::{Config, FeedForward};
use nacre_replay::Stage;
use serde_json::{Value, json};

use super::{
    Clients, Fixture, binaries, checked_archive,
    clients::Transport::{Tcp, Unix},
    error,
    fixture::{copy_tokenizer, hash_text, write_node_definition},
    foreground::{point, start},
};

const PREVIEW: &str = "model/slices-preview";
const EXPORT: &str = "model/export";
const SCOPE: &[&str] = &["jobs/page", "jobs/status", EXPORT, PREVIEW];

fn request(height: &str, slice: Slice, codec: &str, path: &str) -> Value {
    let mut settings = Hasher::new(HashContext::ApiObject);
    settings.update(&VarU64(8).encode_to_vec());
    settings.update(b"Settings");
    json!({"export": {
        "source": {"height": height}, "codec": codec,
        "settings": {"id": hash_text(settings.finalize()), "bytes": "0", "type": "Settings"},
        "slice": URL_SAFE_NO_PAD.encode(slice.encode_to_vec()), "score": false, "path": path,
    }})
}

fn job(reply: &Value) -> &str {
    assert_eq!(reply["ok"], true, "{reply}");
    let id = reply["data"]["job_id"].as_str().unwrap();
    assert_eq!(id.len(), 64);
    id
}

fn preview(
    clients: &mut Clients<'_, '_>,
    args: &[&str],
    input: Value,
    at: &Value,
) -> BTreeMap<String, Value> {
    let [http, cli, mcp] = clients.job_pages(PREVIEW, args, input);
    assert_eq!(cli, http);
    assert_eq!(mcp, http);
    http.into_iter()
        .map(|row| {
            assert_eq!(row["at"], *at);
            (row["name"].as_str().unwrap().to_owned(), row)
        })
        .collect()
}

fn export_eight(clients: &mut Clients<'_, '_>, output: &Path, height: &str) {
    let path = "/v1/model/export";
    let experts = Slice::Experts { count: 8 };
    // Export has a distinct destination per caller. Compare the completed
    // artifacts and their on-disk indexes because job IDs are per request.
    let daemon = |name, transport| {
        let body = request(height, experts.clone(), "safetensors", name).to_string();
        assert_eq!(
            clients
                .endpoints
                .post(transport, path, &clients.denied, &body, 403),
            error("permission-denied")
        );
        assert!(!output.join(name).exists());
        let reply = clients
            .endpoints
            .post(transport, path, &clients.allowed, &body, 200);
        clients.http_status(job(&reply))
    };
    let unix = daemon("unix", Unix);
    let tcp = daemon("tcp", Tcp);
    let cli = clients.cli(
        EXPORT,
        &[
            "--at",
            height,
            "--experts",
            "8",
            "--format",
            "safetensors",
            "--path",
            "cli",
        ],
        0,
    );
    let mcp = clients.tool(
        EXPORT,
        &request(height, experts.clone(), "safetensors", "mcp"),
    );
    let expected = read_index(output.join("unix")).unwrap();
    let mtp = expected.mapping.as_slice().last().unwrap();
    assert_eq!(mtp.layer as usize, Config::nacre_tiny().n);
    assert_eq!(mtp.rows.as_slice().len(), 8);
    assert_eq!(expected.slice, experts);
    for (name, status) in [
        ("unix", unix.clone()),
        ("tcp", tcp),
        ("cli", clients.cli_status(job(&cli))),
        ("mcp", clients.mcp_status(job(&mcp))),
    ] {
        assert_eq!(status["data"]["state"], "complete", "{status}");
        assert_eq!(status["data"]["result"], unix["data"]["result"]);
        assert_eq!(read_index(output.join(name)).unwrap(), expected);
    }
}

#[test]
fn slice_flags() {
    let fixture = Fixture::new(binaries());
    let data = fixture.data();
    let genesis = write_node_definition(&data);
    copy_tokenizer(&data);
    let head = checked_archive::publish(
        &data,
        &checked_archive::bundle(&genesis),
        Stage::MainOne,
        1..=1,
    );
    let height = head.height.to_string();
    let at = point(head.network, head.height, head.block_id);
    let output = fixture.root().join("export");
    fs::create_dir(&output).unwrap();
    let approval = fixture.terminal(
        &["approve-dir", "--export", output.to_str().unwrap()],
        "Type yes to confirm. ",
        "yes",
    );
    assert_eq!(approval["exit"], 0, "{approval}");
    let cli = [SCOPE, &["chain/head"]].concat();
    fixture.grants(&cli, SCOPE);
    let (_node, endpoints) = start(&fixture, head).expect("foreground slice preview fixture");
    let mut clients = Clients::new(&fixture, endpoints, SCOPE);

    let fit = request(
        &height,
        Slice::Fit { bytes: 100_000_000 },
        "safetensors",
        "",
    );
    let metrics = preview(&mut clients, &["--at", &height, "--fit", "0.1"], fit, &at);
    assert_eq!(metrics["export.fit-bytes"]["value"], "100000000");
    assert_eq!(metrics["export.fit-bytes"]["unit"], "bytes");
    let bytes = metrics["export.file-bytes"]["value"]
        .as_str()
        .unwrap()
        .parse::<u64>()
        .unwrap();
    assert!((1..=100_000_000).contains(&bytes));

    let experts = Slice::Experts { count: 8 };
    let input = request(&height, experts.clone(), "safetensors", "");
    let flags = ["--at", &height, "--experts", "8"];
    let metrics = preview(&mut clients, &flags, input.clone(), &at);
    assert_eq!(metrics["export.local-derivative"]["value"], "1");
    let config = Config::nacre_tiny();
    for (layer, cfg) in config.layers.iter().chain([&config.mtp]).enumerate() {
        let name = if layer == config.n {
            "model.mtp".to_owned()
        } else {
            format!("model.layer.{layer}")
        };
        let count = if matches!(cfg.feed_forward, FeedForward::Moe { .. }) {
            8
        } else {
            0
        };
        assert_eq!(
            metrics[&format!("{name}.experts.enabled")]["value"],
            count.to_string()
        );
        let prefix = format!("export.layer.{layer}.row.");
        assert_eq!(
            metrics
                .keys()
                .filter(|key| key.starts_with(&prefix))
                .count(),
            2 * count
        );
        for row in 0..count {
            assert_eq!(
                metrics[&format!("{prefix}{row}.slot")]["value"],
                row.to_string()
            );
            assert_eq!(metrics[&format!("{prefix}{row}.enabled")]["value"], "1");
        }
    }

    for flags in [
        &["--fit", "0.0000000001"][..],
        &["--fit", "18446744073.709551616"],
        &["--fit", "0.1", "--experts", "8"],
        &["--fit", "0.1", "--domain", "news"],
        &["--experts", "8", "--domain", "news"],
    ] {
        let reply = clients.cli(PREVIEW, flags, 1);
        assert_eq!(reply["error"]["code"], "invalid-argument", "{reply}");
    }
    // A structured Slice is one variant. Concatenating two selectors is
    // invalid wire data even though each selector encodes individually.
    let mut mixed = request(&height, experts.clone(), "safetensors", "");
    let mut wire = Slice::Fit { bytes: 100_000_000 }.encode_to_vec();
    wire.extend(experts.encode_to_vec());
    mixed["export"]["slice"] = json!(URL_SAFE_NO_PAD.encode(wire));
    let http = clients.http(PREVIEW, &mixed, 400);
    assert_eq!(http, error("invalid-argument"));
    let export = mixed["export"].to_string();
    let cli = clients.cli(PREVIEW, &["--export", &export], 1);
    assert_eq!(cli["error"]["code"], "invalid-argument");
    let tool = clients
        .mcp
        .call("nacre_model_slices_preview", &mixed.to_string());
    assert_eq!(tool["isError"], true);
    assert_eq!(tool["structuredContent"], http);

    for (operation, path) in [(PREVIEW, ""), (EXPORT, "reserved")] {
        for codec in ["fp8", "gguf"] {
            let input = request(&height, Slice::Full, codec, path);
            let http = clients.http(operation, &input, 409);
            assert_eq!(http["error"]["code"], "unsupported");
            assert_eq!(
                clients.cli(operation, &["--format", codec, "--path", path], 3),
                http
            );
            assert_eq!(clients.tool(operation, &input), http);
        }
    }
    assert!(!output.join("reserved").exists());
    export_eight(&mut clients, &output, &height);
    let denied_export = request(&height, experts, "safetensors", "denied");
    fixture.grants(&["chain/head"], &["chain/head"]);
    let denied = error("permission-denied");
    for (operation, tool, args, input) in [
        (
            PREVIEW,
            "nacre_model_slices_preview",
            flags.as_slice(),
            input,
        ),
        (
            EXPORT,
            "nacre_model_export",
            ["--at", &height, "--experts", "8", "--path", "denied"].as_slice(),
            denied_export,
        ),
    ] {
        assert_eq!(clients.cli(operation, args, 3), denied);
        let reply = clients.mcp.call(tool, &input.to_string());
        assert_eq!(reply["isError"], true);
        assert_eq!(reply["structuredContent"], denied);
    }
    assert!(!output.join("denied").exists());
}
