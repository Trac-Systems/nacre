use std::{
    fs,
    net::{Ipv4Addr, SocketAddrV4},
    time::{Duration, Instant},
};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use nacre_codec::{Decode, Encode, ListProof, Reader};
use nacre_order::{
    BlockHeader,
    node::{BlockInput, Select},
};
use nacre_p2p::{
    AckStatus, Channel, CoreMessage, Get, PeerHints, Sidecar, SidecarConfig, SidecarMessage,
    gossip::gossip_id,
};
use nacre_replay::{Stage, parse_hash};
use nacre_rules::ParameterTable;
use serde_json::{Value, json};

use super::{
    checked_archive::{bundle, open, traces},
    clients::{Endpoints, Transport},
    error,
    fixture::TempTree,
    foreground::point,
    matrix::settle,
    mcp,
    support::{CLI, Home, Install, Seed, directory, eventually, hex, preflight, private},
};

const STAGE: Stage = Stage::MainOne;
const ITEM: &str = "chain/item-proof";
const VERIFY: &str = "verify/dispute";
const RELAY: &str = "chain/relay-dispute";
const SCOPE: &[&str] = &[
    ITEM,
    RELAY,
    "jobs/import",
    "jobs/read",
    "jobs/status",
    "node/peers",
    VERIFY,
    "wallet/balance",
];

#[derive(Clone, Copy)]
enum Client {
    Http(Transport),
    Cli,
    Mcp,
}

const CLIENTS: [Client; 4] = [
    Client::Http(Transport::Unix),
    Client::Http(Transport::Tcp),
    Client::Cli,
    Client::Mcp,
];

struct Calls<'a> {
    home: &'a Home,
    install: &'a Install,
    endpoints: Endpoints,
    allowed: String,
    denied: String,
    mcp: mcp::Session,
}

impl Calls<'_> {
    fn call(
        &mut self,
        client: Client,
        op: &str,
        args: &[&str],
        input: &Value,
        status: u16,
    ) -> Value {
        let path = format!("/v1/{op}");
        match client {
            Client::Http(transport) => {
                self.endpoints
                    .post(transport, &path, &self.allowed, &input.to_string(), status)
            }
            Client::Cli => {
                let (group, method) = op.split_once('/').unwrap();
                let mut words = vec![group, method];
                words.extend_from_slice(args);
                self.home
                    .cli(self.install, &words, if status == 200 { 0 } else { 3 })
            }
            Client::Mcp => {
                let body = input.to_string();
                let reply = if status == 403 {
                    let tool = format!("nacre_{}", op.replace(['/', '-'], "_"));
                    self.mcp.call(&tool, &body)
                } else {
                    match self
                        .home
                        .approved_tool(self.install, &mut self.mcp, op, &body)
                    {
                        Ok(reply) => reply,
                        Err(refusal) => return refusal,
                    }
                };
                assert_eq!(
                    reply["isError"].as_bool().unwrap_or(false),
                    status != 200,
                    "{op}: {}",
                    reply["structuredContent"]["error"]["code"]
                );
                reply["structuredContent"].clone()
            }
        }
    }

    fn same(&mut self, op: &str, args: &[&str], input: &Value) -> Value {
        let [first, rest @ ..] = CLIENTS;
        let expected = self.call(first, op, args, input, 200);
        for client in rest {
            assert_eq!(self.call(client, op, args, input, 200), expected, "{op}");
        }
        expected
    }

    fn denied_http(&self, op: &str, input: &Value) {
        for transport in [Transport::Unix, Transport::Tcp] {
            assert_eq!(
                self.endpoints.post(
                    transport,
                    &format!("/v1/{op}"),
                    &self.denied,
                    &input.to_string(),
                    403
                ),
                error("permission-denied")
            );
        }
    }

    fn job(&mut self, client: Client, op: &str, args: &[&str], input: &Value) -> Value {
        let reply = self.call(client, op, args, input, 200);
        assert_eq!(reply["ok"], true, "{op}: {reply}");
        let id = reply["data"]["job_id"].as_str().unwrap();
        settle(|| {
            self.call(
                client,
                "jobs/status",
                &["--job-id", id],
                &json!({"job_id":id}),
                200,
            )
        })["data"]
            .clone()
    }

    fn result(&mut self, client: Client, status: &Value, kind: &str) -> Value {
        assert_eq!(status["state"], "complete", "{status}");
        let mut read = |id: &str| {
            let response = self.call(
                client,
                "jobs/read",
                &["--id", id, "--offset", "0", "--length", "4096"],
                &json!({"id":id,"offset":"0","length":4096}),
                200,
            );
            let bytes = URL_SAFE_NO_PAD
                .decode(response["data"].as_str().unwrap())
                .unwrap();
            serde_json::from_slice::<Value>(&bytes).unwrap()
        };
        let artifact = read(status["result"]["id"].as_str().unwrap());
        assert_eq!(artifact["kind"], kind, "{artifact}");
        read(artifact["digest"].as_str().unwrap())
    }

    fn import(&mut self, name: &str, raw: &[u8]) -> Value {
        fs::write(self.home.data.join(name), raw).unwrap();
        let kind = "ItemDispute";
        let id = hex(gossip_id(self.home.hello(vec![]).route.net, 70, raw).unwrap());
        let bytes = raw.len().to_string();
        let input = json!({"path":name,"type":kind,"bytes":bytes,"digest":id});
        // Both HTTP listeners use the CLI principal's copy.
        for client in [Client::Cli, Client::Mcp] {
            let status = self.job(
                client,
                "jobs/import",
                &[
                    "--path", name, "--type", kind, "--bytes", &bytes, "--digest", &id,
                ],
                &input,
            );
            assert_eq!(status["state"], "complete", "{name}: {status}");
        }
        json!({"type":kind,"bytes":bytes,"id":id})
    }
}

pub(super) fn input(height: u64, alternate: Option<[u8; 32]>) -> BlockInput {
    let block = traces().block(STAGE, height).unwrap();
    let wire = |kind, id| traces().get(STAGE, kind, &id).unwrap().wire().to_vec();
    let header = wire("BlockHeader", alternate.unwrap_or(block.id));
    let body = wire(
        "BlockBody",
        BlockHeader::decode_exact(&header).unwrap().body_id,
    );
    let payloads = block.summary["inputs"]["payloads"]
        .as_array()
        .unwrap()
        .iter()
        .map(|value| {
            let id = parse_hash(value.as_str().unwrap()).unwrap();
            (id, wire("EditPayload", id))
        })
        .collect();
    BlockInput {
        header,
        body,
        payloads,
    }
}

fn evidence(raw: &[u8]) -> (&[u8], ListProof) {
    let mut reader = Reader::new(raw);
    let (_, _, _, _, path) = nacre_ledger::read_item_dispute(&mut reader).unwrap();
    assert_eq!(reader.remaining(), 0);
    (&raw[..raw.len() - path.encode_to_vec().len()], path)
}

fn delivery(peer: &Sidecar, timeout: Duration) -> Option<nacre_p2p::Payload> {
    let until = Instant::now() + timeout;
    while let Some(remaining) = until.checked_duration_since(Instant::now()) {
        if let SidecarMessage::Deliver { payload, .. } = peer.receive_timeout(remaining).ok()? {
            return Some(payload);
        }
    }
    None
}

#[test]
fn relay_mismatch() {
    let tree = TempTree::new();
    preflight(&tree.0);
    let install = Install::new(&tree.0);
    let home = Home::new(&tree.0, "disputes");
    fs::remove_file(home.config.join("approvals.json")).unwrap();
    private(
        &home.config.join("approvals.json"),
        &json!({"version":1,"data":home.data,"import":home.data}),
    );

    let mut chain = open(
        &home.data,
        &bundle(&home.genesis),
        &ParameterTable::private_tiny(),
    );
    let landing = traces().height(STAGE);
    for height in 1..=landing {
        chain.stage(input(height, None)).unwrap();
    }
    let complaint = &traces().block(STAGE, landing).unwrap().summary["negative"][5];
    let complaint_id = |key: &str| parse_hash(complaint[key].as_str().unwrap()).unwrap();
    let target = complaint_id("block");
    let mismatch = traces()
        .get(STAGE, "ItemDispute", &complaint_id("proof"))
        .unwrap()
        .wire();
    chain.retain_sibling(input(landing, Some(target))).unwrap();
    chain.follow([]).unwrap();
    let pin = chain.read(Select::Head).unwrap();
    let at = pin.at();
    let head = point(at.network, at.height, at.block_id);
    let account = hex(pin.header().unwrap().producer);
    let ledger = pin.ledger().state().clone();
    assert!(chain.verdict(target, 0).is_none());
    drop(chain);

    let (row, path) = evidence(mismatch);
    assert_eq!(path.index(), 0);
    let wrong = [
        row,
        &ListProof::new(1, path.count(), path.siblings().to_vec())
            .unwrap()
            .encode_to_vec(),
    ]
    .concat();

    let probe_dir = directory(&tree.0, "probe");
    let seed = Seed::start(&install, &[&home.sidecar(), &probe_dir]);
    let cli_scope: Vec<_> = ["chain/head", "node/stop"]
        .into_iter()
        .chain(SCOPE.iter().copied())
        .collect();
    home.grants(&cli_scope, SCOPE);
    let daemon = home.start(&install);
    let endpoints = Endpoints {
        tcp: SocketAddrV4::new(
            Ipv4Addr::LOCALHOST,
            fs::read_to_string(home.data.join("api.port"))
                .unwrap()
                .parse()
                .unwrap(),
        ),
        unix: Endpoints::private_endpoint(&home.data),
    };
    let token = fs::read_to_string(home.data.join("api.token")).unwrap();
    let attach = |operations: &[&str]| {
        let reply = endpoints.post(
            Transport::Unix,
            "/v1/auth/attach",
            &token,
            &json!({"principal":CLI,"client":"cli","network":at.network,"fork":at.fork,
                "operations":operations,"seconds":1800})
            .to_string(),
            200,
        );
        reply["data"]["handle"].as_str().unwrap().to_owned()
    };
    let mut calls = Calls {
        allowed: attach(SCOPE),
        denied: attach(&["chain/head"]),
        home: &home,
        install: &install,
        endpoints,
        mcp: home.mcp(&install),
    };

    let hello = home.hello(vec![]);
    let route = hello.route;
    let channel = Channel::new(format!(
        "nacre/{}/{}/disputes",
        route.net.network, route.net.fork
    ))
    .unwrap();
    let mut config = SidecarConfig::new(install.bare.clone(), install.script.clone(), probe_dir);
    config.bootstrap = Some(seed.endpoints.clone());
    config.local_only = true;
    config.domains = vec![hello];
    let peer = Sidecar::spawn(config).unwrap();
    let ack = |command| {
        let reply = peer
            .send(command)
            .unwrap()
            .receive_timeout(Duration::from_secs(30))
            .unwrap()
            .unwrap();
        assert_eq!(
            reply.message,
            SidecarMessage::Ack {
                status: AckStatus::Queued
            }
        );
    };
    ack(CoreMessage::Join {
        channel: channel.clone(),
    });
    ack(CoreMessage::AddPeer { key: seed.keys[0] });
    let peer_key = hex(seed.keys[1]);
    eventually("direct dispute probe", || {
        let response = home.read(&install, &["node", "peers"]);
        response["data"]["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["key"] == peer_key && row["up"] == true)
            .then_some(())
    });

    let asset = hex([0; 32]);
    let balance_input = json!({"account":account,"asset":asset,"source":{"head":true}});
    let balance_args = ["--account", &account, "--asset", &asset, "--source", "head"];
    let balance = calls.same("wallet/balance", &balance_args, &balance_input);
    assert_ne!(balance["data"]["immature"], "0", "{balance}");

    let at_arg = head.to_string();
    let item_input = json!({"at":head,"comparison":"1","position":"0"});
    let item_args = ["--at", &at_arg, "--comparison", "1", "--position", "0"];
    calls.denied_http(ITEM, &item_input);
    let matching = calls.same(ITEM, &item_args, &item_input)["data"].clone();
    assert_eq!(matching["type"], "ItemDispute");
    let wrong = calls.import("wrong-index.nbe", &wrong);
    let mismatch_ref = calls.import("mismatch.nbe", mismatch);

    for (proof, valid, detail) in [
        (&matching, false, "item-correct"),
        (&mismatch_ref, true, "item-mismatch"),
    ] {
        let input = json!({"proof":proof});
        let arg = proof.to_string();
        calls.denied_http(VERIFY, &input);
        for client in CLIENTS {
            let status = calls.job(client, VERIFY, &["--proof", &arg], &input);
            assert_eq!(
                calls.result(client, &status, "Verdict"),
                json!({"at":head,"valid":valid,"detail":detail})
            );
        }
    }
    for (op, proof) in [(VERIFY, &wrong), (RELAY, &wrong), (RELAY, &matching)] {
        let input = json!({"proof":proof});
        let arg = proof.to_string();
        calls.denied_http(op, &input);
        for client in CLIENTS {
            let status = calls.job(client, op, &["--proof", &arg], &input);
            assert_eq!(status["state"], "failed", "{op}: {status}");
            assert_eq!(status["error"], "invalid-argument", "{op}: {status}");
        }
    }
    assert!(delivery(&peer, Duration::from_millis(250)).is_none());

    let request = json!({"proof":mismatch_ref});
    let arg = mismatch_ref.to_string();
    calls.denied_http(RELAY, &request);
    let expected = json!({"id":mismatch_ref["id"]});
    for client in CLIENTS {
        let status = calls.job(client, RELAY, &["--proof", &arg], &request);
        assert_eq!(calls.result(client, &status, "Id"), expected);
    }
    let packet = delivery(&peer, Duration::from_secs(20)).expect("verified mismatch relayed");
    let inv = packet.inventory();
    assert_eq!(hex(inv.id), expected["id"]);
    assert_eq!(packet.inline(), Some(mismatch));
    assert!(
        delivery(&peer, Duration::from_secs(1)).is_none(),
        "proof relayed again"
    );
    let get = Get::from_inventory(1, inv, 0).unwrap();
    let fetch = peer
        .send(CoreMessage::Fetch {
            route,
            get,
            peers_hint: PeerHints::new(vec![seed.keys[0]]).unwrap(),
        })
        .unwrap()
        .receive_timeout(Duration::from_secs(20))
        .unwrap()
        .unwrap();
    let SidecarMessage::FetchResult { data, .. } = fetch.message else {
        panic!("expected retained relay copy")
    };
    assert_eq!(data.content.unwrap().as_slice(), mismatch);
    assert_eq!(
        calls.same("wallet/balance", &balance_args, &balance_input),
        balance
    );

    home.grants(&["chain/head", "node/stop"], &["chain/head"]);
    for (op, args, input) in [
        (ITEM, item_args.as_slice(), item_input),
        (VERIFY, &["--proof", &arg], request.clone()),
        (RELAY, &["--proof", &arg], request),
    ] {
        for client in [Client::Cli, Client::Mcp] {
            assert_eq!(
                calls.call(client, op, args, &input, 403),
                error("permission-denied"),
                "{op}"
            );
        }
    }
    let _ = peer.shutdown();
    calls.mcp.close();
    daemon.stop(&home, &install);

    let reopened = open(
        &home.data,
        &bundle(&home.genesis),
        &ParameterTable::private_tiny(),
    );
    assert_eq!(reopened.evidence().collect::<Vec<_>>(), [mismatch]);
    let pin = reopened.read(Select::Head).unwrap();
    assert_eq!(pin.at(), at);
    assert_eq!(pin.ledger().state(), &ledger);
}
