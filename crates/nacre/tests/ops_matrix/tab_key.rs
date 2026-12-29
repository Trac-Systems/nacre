//! Create tab keys through both daemon listeners, CLI JSON and the MCP
//! stdio tool, open a tab with one of them and reach each principal's cap.
//! The secret half stays in the node's `service/tab-keys`.

use std::{collections::BTreeSet, fs, path::Path};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use nacre_codec::BoundedBytes;
use serde_json::{Value, json};

use super::{
    Clients, Fixture, binaries,
    clients::{Endpoints, Identity, Transport},
    daemon_process::{ChildMode, DaemonProcess},
    error,
    fixture::{copy_node_catalog, copy_tokenizer, write_node_definition},
    tab_12100::{accepted, advance, hash, open, submit, tabs},
};

const CREATE: &str = "serve/tab-key-create";
const OPEN: &str = "wallet/tab-open";
const TABS: &str = "serve/tabs";
const SCOPE: &[&str] = &["chain/head", CREATE, TABS, OPEN];
const PATH: &str = "/v1/serve/tab-key-create";
/// A principal's unused keys.
const UNUSED: usize = 16;

fn index(data: &Path, identity: Identity) -> std::path::PathBuf {
    data.join("service/tab-key-owners").join(
        blake3::hash(identity.principal().as_bytes())
            .to_hex()
            .as_str(),
    )
}

/// The entries of the service directories. A node creates them with its
/// first key.
fn entries(data: &Path) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    let service = data.join("service");
    let mut pending = Vec::from_iter(service.exists().then_some(service));
    while let Some(dir) = pending.pop() {
        for entry in fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            names.insert(path.strip_prefix(data).unwrap().display().to_string());
            if path.is_dir() {
                pending.push(path);
            }
        }
    }
    names
}

struct Keys<'a> {
    data: &'a Path,
    replies: Vec<String>,
}

impl Keys<'_> {
    /// Check one created key and the files that name it. Returns its public
    /// key bytes.
    fn created(&mut self, identity: Identity, reply: Value) -> Vec<u8> {
        assert_eq!(reply["ok"], true, "{reply}");
        let fields = reply["data"].as_object().unwrap();
        assert_eq!(fields.len(), 2, "{reply}");
        let public = URL_SAFE_NO_PAD
            .decode(fields["key"].as_str().unwrap())
            .unwrap();
        // A hybrid ML-DSA-65 and Ed25519 public key.
        assert_eq!((public[0], public.len()), (0, 1 + 1952 + 32));
        let digest = blake3::hash(&public).to_hex().to_string();
        assert_eq!(fields["digest"], digest.as_str(), "{reply}");
        let name = format!("{digest}.nbe");
        assert_eq!(
            fs::read(index(self.data, identity).join(&name)).unwrap(),
            public
        );
        let secret = self.data.join("service/tab-keys").join(&name);
        assert_eq!(fs::read(secret).unwrap().len(), 64);
        self.replies.push(reply.to_string());
        public
    }

    fn refused(&mut self, reply: Value, code: &str) -> Value {
        assert_eq!(reply["error"]["code"], code, "{reply}");
        self.replies.push(reply.to_string());
        reply
    }

    /// No reply carries any secret seed, half or its text spellings.
    fn private(&self) {
        let keys = self.data.join("service/tab-keys");
        for entry in fs::read_dir(keys).unwrap() {
            let seeds = fs::read(entry.unwrap().path()).unwrap();
            for part in [&seeds[..], &seeds[..32], &seeds[32..]] {
                let hex: String = part.iter().map(|byte| format!("{byte:02x}")).collect();
                for spelling in [hex, URL_SAFE_NO_PAD.encode(part)] {
                    for reply in &self.replies {
                        assert!(!reply.contains(&spelling), "a reply holds a secret");
                    }
                }
            }
        }
    }
}

#[test]
fn tab_key() {
    let fixture = Fixture::new(binaries());
    let data = fixture.data();
    write_node_definition(&data);
    copy_node_catalog(&data);
    copy_tokenizer(&data);
    fixture.grants(SCOPE, SCOPE);
    let daemon = fixture.test_command();
    let mut child = DaemonProcess::launch(
        Path::new(daemon.get_program()),
        fixture.root(),
        ChildMode::TabSettlement,
    );
    let ready: Value = serde_json::from_str(&child.event()).unwrap();
    let endpoints = Endpoints {
        tcp: ready["tcp"].as_str().unwrap().parse().unwrap(),
        unix: Endpoints::private_endpoint(&data),
    };
    assert!(endpoints.tcp.ip().is_loopback());
    let mut clients = Clients::new(&fixture, endpoints, SCOPE);
    let mut keys = Keys {
        data: &data,
        replies: Vec::new(),
    };

    // Each binding creates its own key. HTTP and the CLI act for the CLI
    // principal, MCP for its own. A handle without the operation creates none.
    let before = entries(&data);
    for transport in [Transport::Unix, Transport::Tcp] {
        let denied = clients
            .endpoints
            .post(transport, PATH, &clients.denied, "{}", 403);
        assert_eq!(
            keys.refused(denied, "permission-denied"),
            error("permission-denied")
        );
    }
    assert_eq!(entries(&data), before);
    let mut operator = Vec::new();
    for transport in [Transport::Unix, Transport::Tcp] {
        let reply = clients
            .endpoints
            .post(transport, PATH, &clients.allowed, "{}", 200);
        operator.push(keys.created(Identity::Cli, reply));
    }
    let reply = clients.cli(CREATE, &[], 0);
    operator.push(keys.created(Identity::Cli, reply));
    let assistant = keys.created(Identity::Mcp, clients.tool(CREATE, &json!({})));
    let distinct: BTreeSet<_> = operator.iter().chain([&assistant]).collect();
    assert_eq!(distinct.len(), 4);
    assert_eq!(
        fs::read_dir(index(&data, Identity::Cli)).unwrap().count(),
        3
    );
    assert_eq!(
        fs::read_dir(index(&data, Identity::Mcp)).unwrap().count(),
        1
    );

    // Open a tab with the key the CLI created and land it.
    let account = &ready["client"];
    let provider = hash(&ready["provider"]);
    let total_key = BoundedBytes::new(operator[2].clone()).unwrap();
    let action = open(provider, 5_000_000, &total_key);
    accepted(
        &mut clients,
        OPEN,
        &submit(&ready["at"], account, 0, 0),
        &action,
    );
    advance(&mut child, "land", 5);
    let listed = tabs(&mut clients, account);
    assert_eq!(listed.len(), 1);
    let terms = URL_SAFE_NO_PAD.decode(&action).unwrap();
    assert_eq!(listed[0]["terms"], URL_SAFE_NO_PAD.encode(&terms[1..]));

    // The landed tab uses one of the three keys. The cap counts only the
    // CLI principal's unused keys.
    for _ in 2..UNUSED {
        let reply = clients
            .endpoints
            .post(Transport::Unix, PATH, &clients.allowed, "{}", 200);
        keys.created(Identity::Cli, reply);
    }
    let before = entries(&data);
    let mut refusals = Vec::new();
    for transport in [Transport::Unix, Transport::Tcp] {
        let reply = clients
            .endpoints
            .post(transport, PATH, &clients.allowed, "{}", 409);
        refusals.push(keys.refused(reply, "limit-exceeded"));
    }
    let reply = clients.cli(CREATE, &[], 3);
    refusals.push(keys.refused(reply, "limit-exceeded"));
    assert!(
        refusals.iter().all(|reply| *reply == refusals[0]),
        "{refusals:?}"
    );
    assert_eq!(entries(&data), before);
    assert_eq!(
        fs::read_dir(index(&data, Identity::Cli)).unwrap().count(),
        UNUSED + 1
    );
    let second = keys.created(Identity::Mcp, clients.tool(CREATE, &json!({})));
    assert_ne!(second, assistant);

    // Without the grant neither client creates a key.
    fixture.grants(&["chain/head"], &["chain/head"]);
    let before = entries(&data);
    let expected = error("permission-denied");
    let reply = clients.cli(CREATE, &[], 3);
    assert_eq!(keys.refused(reply, "permission-denied"), expected);
    let reply = clients.tool(CREATE, &json!({}));
    assert_eq!(keys.refused(reply, "permission-denied"), expected);
    assert_eq!(entries(&data), before);
    keys.private();
    drop(clients);
    child.stop();
}
