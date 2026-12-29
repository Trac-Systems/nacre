use std::{
    fs,
    net::{Ipv4Addr, SocketAddrV4},
    path::Path,
    process::{Command, Output, Stdio},
};

use nacre_replay::Stage;
use serde_json::{Value, json};

use super::{
    binaries, checked_archive,
    clients::{
        Endpoints, Fixture, Identity, Transport,
        Transport::{Tcp, Unix},
    },
    error,
    fixture::{copy_tokenizer, hash_text, write_node_definition},
    foreground::{self, Foreground},
    fresh_data::same_status,
    fresh_install::hub_expression,
    mcp::Session,
};

const ALLOWED: &[&str] = &["chain/head", "node/status", "node/stop"];
const RESTRICTED: &[&str] = &["chain/head"];
const START: &str = "/run/start/argv";
const STATUS: &str = "/run/status/argv";
const GUARD: &str = "/run/stopGuard/argv";
const STOP: &str = "/run/stop/argv";
const MCP: &str = "/mcp/argv";

fn command(fixture: &Fixture<'_>, manifest: &Value, entry: &str, data: &Path) -> Command {
    let mut argv = manifest.pointer(entry).unwrap().as_array().unwrap().iter();
    assert_eq!(argv.next().unwrap(), "{binary}");
    let mut command = fixture.cli_command();
    for argument in argv {
        match argument.as_str().unwrap() {
            "{data}" => command.arg(data),
            text => command.arg(text),
        };
    }
    command
}

fn cli_output(mut command: Command, exit: i32) -> Output {
    let output = command.output().unwrap();
    assert_eq!(output.status.code(), Some(exit), "{command:?}: {output:?}");
    output
}

fn cli_json(command: Command, exit: i32) -> Value {
    serde_json::from_slice(&cli_output(command, exit).stdout).unwrap()
}

fn attach(
    fixture: &Fixture<'_>,
    endpoints: &Endpoints,
    identity: Identity,
    scope: &[&str],
) -> String {
    let mut body = fixture.attach_body(identity, scope);
    body["seconds"] = json!(60);
    endpoints.post(
        Unix,
        "/v1/auth/attach",
        &fixture.bootstrap(),
        &body.to_string(),
        200,
    )["data"]["handle"]
        .as_str()
        .unwrap()
        .to_owned()
}

fn exam_duty(fixture: &Fixture<'_>, phase: &str) {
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
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("1 passed"),
        "{output:?}"
    );
}

#[test]
fn hub_attach() {
    let manifest: Value = serde_json::from_str(include_str!("../../../../agenthub.json")).unwrap();
    assert_eq!(manifest["run"]["start"]["mode"], "foreground");
    assert_eq!(manifest["run"]["status"]["running"], "ok");
    let guard = manifest["run"]["stopGuard"]["expect"].as_str().unwrap();
    assert_eq!(guard, "!data.pending");

    let fixture = Fixture::new(binaries());
    let data = fixture.data();
    let hub = |entry| command(&fixture, &manifest, entry, &data);
    let hub_json = |entry| {
        let mut command = hub(entry);
        command.arg("--json");
        command
    };
    let genesis = write_node_definition(&data);
    copy_tokenizer(&data);
    let at = checked_archive::publish(
        &data,
        &checked_archive::bundle(&genesis),
        Stage::MainOne,
        1..=1,
    );
    exam_duty(&fixture, "prepare");
    exam_duty(&fixture, "assign");
    fixture.grants(ALLOWED, ALLOWED);

    let (mut standalone, endpoints) = foreground::start(&fixture, at).expect("standalone listener");
    let original_bootstrap = fixture.bootstrap();
    let cli = attach(&fixture, &endpoints, Identity::Cli, ALLOWED);
    let mcp_handle = attach(&fixture, &endpoints, Identity::Mcp, ALLOWED);
    let denied = attach(&fixture, &endpoints, Identity::Cli, RESTRICTED);
    let mut mcp = Session::open_stdio(hub(MCP), "hub-attach");
    let read = cli_json(hub(STATUS), 0);
    let deadline = json!({"anchor":hash_text(genesis.hash()),"start":"1","trial":"0","seal":"2",
        "draw_height":"5","first":"8","last":"18"});
    assert_eq!(read["data"]["pending"], deadline);
    let guarded = cli_json(hub(GUARD), 0);
    assert_eq!(
        guarded,
        json!({"ok":true,"data":{"running":true,"pending":deadline}})
    );
    assert!(!hub_expression(guard, &guarded));
    // Both the exact manifest command and its JSON form reuse the writer.
    cli_output(hub(START), 0);
    same_status(&cli_json(hub_json(START), 0), &read, "start");
    assert!(
        fixture.bootstrap() == original_bootstrap,
        "the writer changed"
    );

    let status_tool = fixture
        .approved_tool(&mut mcp, "node/status", "{}")
        .unwrap();
    let busy = json!({"ok":false,"error":{
        "code":"busy","message":"The operation is busy.","hint":"","deadline":deadline
    }});
    for transport in [Unix, Tcp] {
        same_status(
            &endpoints.post(transport, "/v1/node/status", &cli, "{}", 200),
            &read,
            "listener",
        );
        // The MCP principal has its own status view of the same obligations.
        let approval = fixture.review("node/status", "{}", "mcp").unwrap();
        let mut request = endpoints.request(transport, "/v1/node/status", &mcp_handle, "{}");
        request.headers.push(("X-Nacre-Decision", approval));
        same_status(
            &endpoints.send(transport, request, 200),
            &status_tool["structuredContent"],
            "approved MCP handle",
        );
        assert_eq!(
            endpoints.post(transport, "/v1/node/stop", &cli, "{}", 409),
            busy
        );
        for path in ["/v1/node/status", "/v1/node/stop"] {
            assert_eq!(
                endpoints.post(transport, path, &denied, "{}", 403),
                error("permission-denied")
            );
        }
    }
    cli_output(hub(STOP), 3);
    assert_eq!(cli_json(hub_json(STOP), 3), busy);
    let mcp_stop = match fixture.approved_tool(&mut mcp, "node/stop", "{}") {
        Ok(reply) => reply["structuredContent"].clone(),
        Err(refusal) => refusal,
    };
    assert_eq!(mcp_stop, busy);
    standalone.assert_running();
    same_status(&cli_json(hub(STATUS), 0), &read, "status");

    fixture.grants(RESTRICTED, RESTRICTED);
    assert_eq!(cli_json(hub_json(START), 3), error("permission-denied"));
    assert_eq!(cli_json(hub(STATUS), 3), error("permission-denied"));
    assert_eq!(cli_json(hub(GUARD), 3), error("permission-denied"));
    assert_eq!(cli_json(hub_json(STOP), 3), error("permission-denied"));
    for tool in ["nacre_node_status", "nacre_node_stop"] {
        assert_eq!(
            mcp.call(tool, "{}")["structuredContent"],
            error("permission-denied")
        );
    }
    standalone.assert_running();
    mcp.close();

    // Simulate an interrupted standalone session, then discard the unsent
    // fixture duty offline. The trial is still live on the same checked head.
    drop(standalone);
    exam_duty(&fixture, "settle");
    fixture.grants(ALLOWED, ALLOWED);
    let mut mcp = Session::open_stdio(hub(MCP), "hub-attach-clear");
    let ack = json!({"ok":true,"data":{"accepted":true}});
    enum StopClient {
        Http(Transport),
        Cli,
        Mcp,
        Hub,
    }
    for client in [
        StopClient::Http(Unix),
        StopClient::Http(Tcp),
        StopClient::Cli,
        StopClient::Mcp,
        StopClient::Hub,
    ] {
        let mut start = hub(START);
        start.stdout(Stdio::piped());
        let mut writer = Foreground::spawn(start);
        assert!(
            !writer.startup_line().is_empty(),
            "Hub start produced no status"
        );
        writer.assert_running();
        assert_eq!(
            cli_json(hub(STATUS), 0)["data"]["head"],
            read["data"]["head"]
        );
        let idle = cli_json(hub(GUARD), 0);
        assert_eq!(
            idle,
            json!({"ok":true,"data":{"running":true,"pending":null}})
        );
        assert!(hub_expression(guard, &idle));
        // Each accepted stop consumes its writer, so restart for each client.
        let reply = match client {
            StopClient::Http(transport) => {
                let port = fs::read_to_string(data.join("api.port"))
                    .unwrap()
                    .parse()
                    .unwrap();
                let endpoints = Endpoints {
                    tcp: SocketAddrV4::new(Ipv4Addr::LOCALHOST, port),
                    unix: Endpoints::private_endpoint(&data),
                };
                let handle = attach(&fixture, &endpoints, Identity::Cli, &["node/stop"]);
                endpoints.post(transport, "/v1/node/stop", &handle, "{}", 200)
            }
            StopClient::Cli => cli_json(hub_json(STOP), 0),
            StopClient::Mcp => {
                fixture.approved_tool(&mut mcp, "node/stop", "{}").unwrap()["structuredContent"]
                    .clone()
            }
            StopClient::Hub => {
                assert_eq!(cli_output(hub(STOP), 0).stdout, b"accepted: true\n");
                ack.clone()
            }
        };
        assert_eq!(reply, ack);
        writer.wait();
        Endpoints::assert_closed(&data);
        assert_eq!(cli_json(hub(STATUS), 2)["error"]["code"], "unavailable");
        let stopped = cli_json(hub(GUARD), 0);
        assert_eq!(
            stopped,
            json!({"ok":true,"data":{"running":false,"pending":null}})
        );
        assert!(hub_expression(guard, &stopped));
    }
    mcp.close();
}
