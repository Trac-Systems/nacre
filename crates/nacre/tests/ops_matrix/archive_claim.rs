use std::{
    fs,
    net::{Ipv4Addr, SocketAddrV4},
    path::Path,
    process::{Command, Stdio},
};

use nacre_order::node::At;
use nacre_replay::Stage;
use serde_json::{Value, json};

use super::{
    checked_archive,
    clients::{Endpoints, Transport},
    daemon_process::STARTUP_WAIT,
    error,
    fixture::{TempTree, hash_text},
    foreground::{Foreground, point},
    mcp::Session,
    support::{self, CLI, Home, Install, Seed},
};

const CHECK: &str = "archive/check";
const ROUTE: &str = "/v1/archive/check";
const SCOPE: &[&str] = &[CHECK, "chain/head", "node/stop"];
const DENIED: &[&str] = &["chain/head", "node/stop"];
const RECORD: &str = "chain/00000000000000000001.nbe";

fn start(home: &Home, executable: &Path, kind: &str) -> (Foreground, Endpoints) {
    let mut command = Command::new(executable);
    command
        .env_clear()
        .env("HOME", &home.home)
        .env("TMPDIR", &home.home)
        .args(["node", "start", "--json", "--data"])
        .arg(&home.data)
        .args(["--kind", kind])
        .stdout(Stdio::piped());
    let mut node = Foreground::spawn(command);
    let status: Value = serde_json::from_str(&node.startup_line()).unwrap();
    assert_eq!(status["data"]["kind"], kind, "{status}");
    let port = fs::read_to_string(home.data.join("api.port"))
        .unwrap()
        .parse()
        .unwrap();
    let endpoints = Endpoints {
        tcp: SocketAddrV4::new(Ipv4Addr::LOCALHOST, port),
        unix: Endpoints::private_path(&home.data),
    };
    (node, endpoints)
}

fn attach(home: &Home, endpoints: &Endpoints, operations: &[&str]) -> String {
    let (network, fork) = home.net();
    let input = json!({"principal":CLI,"client":"cli","network":network,"fork":fork,
                      "operations":operations,"seconds":600});
    let bootstrap = fs::read_to_string(home.data.join("api.token")).unwrap();
    let reply = endpoints.post(
        Transport::Unix,
        "/v1/auth/attach",
        &bootstrap,
        &input.to_string(),
        200,
    );
    reply["data"]["handle"].as_str().unwrap().to_owned()
}

fn input(home: &Home, at: At, nonce: u8) -> Value {
    json!({"challenge":hash_text([nonce; 32]), "genesis":hash_text(home.genesis.hash()),
           "split":null, "at":point(at.network, at.height, at.block_id)})
}

fn envelope(input: &Value, boundary: &Value, custody: bool, available: bool) -> Value {
    json!({"ok":true,"data":{"challenge":input["challenge"], "genesis":input["genesis"],
           "split":input["split"], "at":input["at"], "boundary":boundary,
           "mode":"sample", "checked":true, "custody":custody, "available":available}})
}

struct Clients<'a> {
    home: &'a Home,
    install: &'a Install,
    endpoints: Endpoints,
    handle: String,
    mcp: Session,
}

impl<'a> Clients<'a> {
    fn new(home: &'a Home, install: &'a Install, endpoints: Endpoints) -> Self {
        let handle = attach(home, &endpoints, SCOPE);
        Self {
            home,
            install,
            endpoints,
            handle,
            mcp: home.mcp(install),
        }
    }

    fn same(&mut self, input: &Value, status: u16) -> Value {
        let body = input.to_string();
        let request = self
            .endpoints
            .request(Transport::Unix, ROUTE, &self.handle, &body);
        let daemon =
            self.endpoints
                .send_with_timeout(Transport::Unix, request, status, STARTUP_WAIT);
        let at = input["at"].to_string();
        let split = input["split"].as_str().unwrap_or("null");
        let args = [
            "archive",
            "check",
            "--challenge",
            input["challenge"].as_str().unwrap(),
            "--genesis",
            input["genesis"].as_str().unwrap(),
            "--split",
            split,
            "--at",
            &at,
        ];
        assert_eq!(
            self.home
                .cli(self.install, &args, if status == 200 { 0 } else { 3 }),
            daemon
        );
        match self
            .home
            .approved_tool(self.install, &mut self.mcp, "archive/check", &body)
        {
            Ok(tool) => {
                assert_eq!(tool["isError"], status != 200);
                assert_eq!(tool["structuredContent"], daemon);
            }
            Err(refusal) => assert_eq!(refusal, daemon),
        }
        daemon
    }

    fn stop(self, node: Foreground) {
        self.mcp.close();
        assert_eq!(
            self.home.cli(self.install, &["node", "stop"], 0)["data"]["accepted"],
            true
        );
        node.wait();
    }
}

#[test]
fn archive_claim() {
    let tree = TempTree::new();
    support::preflight(&tree.0);
    let install = Install::new(&tree.0);
    let home = Home::new(&tree.0, "a");
    let _seed = Seed::start(&install, &[&home.sidecar()]);
    let head = checked_archive::publish(
        &home.data,
        &checked_archive::bundle(&home.genesis),
        Stage::MainOne,
        1..=1,
    );
    let genesis = At {
        height: 0,
        block_id: home.genesis.hash(),
        ..head
    };
    let boundary = point(genesis.network, genesis.height, genesis.block_id);
    home.grants(SCOPE, SCOPE);

    let (node, endpoints) = start(&home, &install.nacre, "full");
    let mut clients = Clients::new(&home, &install, endpoints);
    assert_eq!(
        clients.same(&input(&home, head, 1), 409)["error"]["code"],
        "unverified"
    );
    clients.stop(node);

    let (node, endpoints) = start(&home, &install.nacre, "archive");
    let mut clients = Clients::new(&home, &install, endpoints);
    let mut wrong_split = input(&home, head, 2);
    wrong_split["split"] = json!(hash_text([2; 32]));
    assert_eq!(
        clients.same(&wrong_split, 409)["error"]["code"],
        "wrong-branch"
    );
    let first = input(&home, head, 3);
    assert_eq!(
        clients.same(&first, 200),
        envelope(&first, &boundary, true, true)
    );
    assert_eq!(
        clients.endpoints.post(
            Transport::Tcp,
            ROUTE,
            &clients.handle,
            &first.to_string(),
            403
        ),
        error("permission-denied")
    );

    let retained = home.data.join(RECORD);
    let withheld = tree.0.join("withheld");
    fs::rename(&retained, &withheld).unwrap();
    let missing = input(&home, head, 4);
    assert_eq!(
        clients.same(&missing, 200),
        envelope(&missing, &boundary, false, false)
    );
    let ancestor = input(&home, genesis, 5);
    assert_eq!(
        clients.same(&ancestor, 200),
        envelope(&ancestor, &boundary, true, true)
    );
    fs::rename(&withheld, &retained).unwrap();
    let restored = input(&home, head, 6);
    assert_eq!(
        clients.same(&restored, 200),
        envelope(&restored, &boundary, true, true)
    );

    home.grants(DENIED, DENIED);
    assert_eq!(
        clients.same(&input(&home, head, 7), 403),
        error("permission-denied")
    );
    clients.stop(node);
    home.grants(SCOPE, SCOPE);

    let offline = support::directory(&tree.0, "offline").join("nacre");
    fs::copy(&install.nacre, &offline).unwrap();
    let (node, endpoints) = start(&home, &offline, "archive");
    let mut clients = Clients::new(&home, &install, endpoints);
    let local = input(&home, head, 8);
    assert_eq!(
        clients.same(&local, 200),
        envelope(&local, &boundary, true, false)
    );
    clients.stop(node);
}
