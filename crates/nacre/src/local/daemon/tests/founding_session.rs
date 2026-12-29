//! Unattended filing by the node itself on a disposable founding network.
//! After one main-key grant of session permissions 47, 48 and 49 and the
//! session seed in the node's `sessions` directory, `work/commit-prepare`
//! signs the version 8 commitment and its pledge, `work/commit` files it,
//! `work/reveal` with the commitment alone builds and signs the opening from
//! the node's own archive, and the edit lands through the node's producer.
//! Without the grant, and again once the main key revokes it, the node
//! refuses to sign.

use std::{
    fs,
    io::Write,
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::Path,
    sync::Arc,
};

use nacre_codec::{Encode, Hash, HashContext, List, Network, SortedSet, VarU64, h};
use nacre_crypto::{HybridSecretKey, Net, SigningPurpose};
use nacre_ledger::{
    AccountSigningContext, AssetLimit, AuthorityAction, AuthorityPolicy, Proof, SafetyTerms,
    SessionGrant,
};
use nacre_model::Profile;
use serde_json::{Value, json};

use super::training::dispatch;
use crate::local::{
    admit::{Admission, Hosting},
    auth::{Auth, Client, Invoker, Peer},
    daemon::{Headroom, Node, Options, object, open},
    fixture_daemon::fixture::{TempTree, copy_tokenizer},
    founding_home,
    journal::Journal,
    launcher::{Launcher, RootKind},
    private,
    roots::Root,
    training_host::produce_here,
};

const PRINCIPAL: &str = "operator";
/// Session permissions 47 (pledge), 48 (commitment) and 49 (opening).
const AUTOMATION: u64 = (1 << 47) | (1 << 48) | (1 << 49);
const SCOPE: [&str; 6] = [
    "jobs/status",
    "work/build",
    "work/commit",
    "work/commit-prepare",
    "work/release-status",
    "work/reveal",
];

fn hex(id: Hash) -> String {
    blake3::Hash::from_bytes(id).to_hex().to_string()
}

fn private_dir(path: &Path) {
    fs::DirBuilder::new().mode(0o700).create(path).unwrap();
}

fn private_file(path: &Path, bytes: &[u8]) {
    fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(path)
        .unwrap()
        .write_all(bytes)
        .unwrap();
}

/// The author: the funded fixture account of the test-only key.
fn author_key() -> HybridSecretKey {
    HybridSecretKey::from_seeds(&[1; 32], &[2; 32]).unwrap()
}

fn author() -> Hash {
    let rule = nacre_ledger::AuthRule::Single(Box::new(author_key().public_key().unwrap()));
    h(HashContext::Account, &rule.encode_to_vec())
}

/// The fixture edit of the tiny zero model: one cell of each of three
/// tensors set to 1.
fn edit_payload() -> Vec<u8> {
    use nacre_edit::{EditPayload, Kind, Op, Origin, Recipe, Region, Span};

    let manifest = nacre_store::Manifest::genesis(Profile::NacreTiny).unwrap();
    let operations = ["embed_tokens.weight", "norm.weight", "lm_head.weight"]
        .into_iter()
        .map(|name| {
            let (id, tensor) = manifest
                .tensors()
                .iter()
                .enumerate()
                .find(|(_, tensor)| tensor.name() == name)
                .unwrap();
            Op::Replace {
                dst: Region {
                    tensor_id: id as u64,
                    slot: None,
                    axes: tensor
                        .shape()
                        .iter()
                        .map(|_| Span { lo: 0, hi: 1 })
                        .collect(),
                },
                values: vec![1.0f32.to_bits()],
            }
        })
        .collect();
    EditPayload {
        kind: Kind::Replace,
        rebase: false,
        operations,
        recipe: Recipe {
            method: "test".into(),
            probes: Vec::new(),
            data: Vec::new(),
            optimizer: "none".into(),
            settings: Vec::new(),
            seed: [0; 32],
            contributor: Origin::Script {
                builder_id: "r".into(),
            },
        },
    }
    .encode(&nacre_edit::Limits::default())
    .unwrap()
}

/// A founding home with the training grant, the build payload and the
/// automation key's seed in `sessions`.
fn founding_launcher(tree: &TempTree, automation: &[u8; 64], payload: &[u8]) -> (Launcher, u32) {
    let data = tree.0.join("data");
    let config = tree.0.join("config");
    for path in [&data, &config] {
        private_dir(path);
    }
    let network = Network::from_id(u32::from_le_bytes(*b"NT1\0")).unwrap();
    founding_home::write_founding_definition(&data, network, Profile::NacreTiny, private_dir);
    // The export's typed input, which provisioning leaves out.
    fs::remove_file(data.join(founding_home::DOCUMENTS).join("parameters.nbe")).unwrap();
    copy_tokenizer(&data);

    let training = data.join("training");
    private_dir(&training);
    let payload_id = h(HashContext::EditPayload, payload);
    let (payout, work, filing): (Hash, Hash, Hash) = ([0x73; 32], [8; 32], [9; 32]);
    let policy = json!({
        "version":1,"payout":payout,"grants":[{
            "principal":PRINCIPAL,"network":network.id(),"fork":0,"account":author(),
            "work":work,"filing":filing,"requests":200,"expiry":100_000,
            "fees":1_000_000_000_000u64,"device_millis":600_000,"opening_millis":60_000,
            "build_payload":payload_id,
        }],
    });
    private_file(&training.join("policy.json"), policy.to_string().as_bytes());
    private_file(
        &training.join(format!("build-{}.nbe", hex(payload_id))),
        payload,
    );
    let sessions = data.join("sessions");
    private_dir(&sessions);
    private_file(
        &sessions.join(format!("key-{}-0.seed", hex(author()))),
        automation,
    );

    let config = Root::test_approved(&config);
    private::replace(
        &config,
        "approvals.json",
        json!({"version":1,"data":data}).to_string().as_bytes(),
    )
    .unwrap();
    let grants = json!({"version":1,"grants":[{"client":"cli","principal":PRINCIPAL,
        "network":network.id(),"fork":0,"operations":SCOPE}]});
    private::replace(&config, "grants.json", grants.to_string().as_bytes()).unwrap();
    (Launcher::from_config(&config, &data).unwrap(), network.id())
}

fn attach(admission: &Admission<Node>, launcher: &Launcher, network: u32) -> String {
    let invoking = Invoker {
        principal: PRINCIPAL,
        client: Client::Cli,
    };
    let token = launcher.bootstrap_token().unwrap();
    let request = json!({"principal":PRINCIPAL,"client":"cli","network":network,"fork":0,
        "operations":SCOPE,"seconds":3600});
    let handle = admission
        .update(|auth, _| {
            auth.dispatch(
                "/v1/auth/attach",
                request.to_string().as_bytes(),
                Peer::test_launcher(invoking),
                Some(&token),
            )
        })
        .unwrap()
        .unwrap();
    let attached: Value = serde_json::from_slice(&handle).unwrap();
    attached["data"]["handle"].as_str().unwrap().to_owned()
}

/// A SignedTx 3 of the author's main key with these actions.
fn main_key_tx(admission: &Admission<Node>, net: Net, nonce: u64, actions: &[&[u8]]) -> Vec<u8> {
    let policy = admission
        .update(|_, node| {
            let pin = node.0.read(nacre_order::node::Select::Head).unwrap();
            AuthorityPolicy::from_table(pin.parameters()).unwrap()
        })
        .unwrap();
    let mut core = 3u16.encode_to_vec();
    net.network_id().encode(&mut core);
    net.fork_id().encode(&mut core);
    author().encode(&mut core);
    0u16.encode(&mut core);
    nonce.encode(&mut core);
    core.push(0);
    core.push(0);
    1u128.encode(&mut core);
    0u128.encode(&mut core);
    3_000_000u64.encode(&mut core);
    1_000u64.encode(&mut core);
    core.push(0);
    VarU64(actions.len() as u64).encode(&mut core);
    for action in actions {
        core.extend(*action);
    }
    core.push(0);
    let signing = AccountSigningContext::from_transaction_core(
        net,
        SigningPurpose::Tx,
        SigningPurpose::Tx.signer_role(),
        author(),
        &core,
        policy,
    )
    .unwrap();
    let proof = Proof::new(vec![author_key().sign(signing.message()).unwrap()]).unwrap();
    let mut out = 3u16.encode_to_vec();
    out.extend(&core);
    proof.encode(&mut out);
    out.push(0);
    out
}

fn head(admission: &Admission<Node>) -> u64 {
    admission
        .update(|_, node| node.checked_head().unwrap().height)
        .unwrap()
}

fn with_ledger<T>(admission: &Admission<Node>, read: impl FnOnce(&nacre_ledger::Ledger) -> T) -> T {
    admission
        .update(|_, node| {
            let pin = node.0.read(nacre_order::node::Select::Head).unwrap();
            read(pin.ledger().ledger())
        })
        .unwrap()
}

fn budget() -> Value {
    json!({"account":hex(author()),"key_id":0,"requests":200,"expiry":"100000",
        "fee_cap":"1000000000000","spend_cap":"0"})
}

/// The node refuses to sign for want of an installed session key. The
/// local connection sends the reason's message and hint with the code.
fn assert_no_session(request: impl FnOnce() -> Value) {
    let (reply, reason) = crate::failure::with_request_refusal(request);
    assert_eq!(reply["error"]["code"], "human-action-required", "{reply}");
    assert_eq!(
        reason,
        Some(crate::failure::RefusalReason::NoTrainingSession),
        "{reply}"
    );
}

#[test]
fn the_node_signs_files_and_opens_a_founding_edit_until_the_session_is_revoked() {
    let tree = TempTree::new();
    let automation_seed = [[73u8; 32], [74; 32]].concat();
    let automation = HybridSecretKey::from_seeds(&[73; 32], &[74; 32]).unwrap();
    let payload = edit_payload();
    let (launcher, network) = founding_launcher(
        &tree,
        automation_seed.as_slice().try_into().unwrap(),
        &payload,
    );
    let net = Net::new(network, 0).unwrap();
    let options = Options::from_fields(&object([])).unwrap();
    let (node, lock) = open(&launcher, &options, &Headroom(u128::MAX)).unwrap();
    let data = launcher.root(RootKind::Data).unwrap();
    let auth = Auth::start_locked(data, launcher.config().clone(), net, lock).unwrap();
    let mut journal = Journal::open(data).unwrap();
    node.13.provision(&mut journal, net).unwrap();
    let admission = Arc::new(Admission::new(auth, journal, node, Hosting::Standalone));
    let bearer = attach(&admission, &launcher, network);
    let post = |operation: &str, input: Value| dispatch(&admission, &bearer, operation, input);
    let payload_ref = json!({"type":"EditPayload","id":hex(h(HashContext::EditPayload, &payload)),
        "bytes":payload.len().to_string()});
    let prepare = || {
        post(
            "work/commit-prepare",
            json!({"payload":payload_ref,"sign":true}),
        )
    };

    // Every block below is staged on this thread, where the fixture
    // account holds its funds from height one.
    let _funds = nacre_order::node::fixture_funds(250_000_000);
    produce_here(&admission, &[]).unwrap();
    assert_no_session(prepare);

    // The person's one main-key step: grant the automation key.
    let pledge = SafetyTerms::FOUNDING.author_pledge;
    let grant = AuthorityAction::AddSessionKey(Box::new(SessionGrant {
        key: Box::new(automation.public_key().unwrap()),
        co_key: None,
        expiry_height: 10_000,
        max_per_day: List::new(vec![AssetLimit {
            asset: [0; 32],
            limit: 3 * pledge,
        }])
        .unwrap(),
        recipients: Some(SortedSet::new(vec![]).unwrap()),
        actions: AUTOMATION,
        lane: 1,
        calls: SortedSet::new(vec![]).unwrap(),
    }))
    .encode_to_vec();
    produce_here(&admission, &[main_key_tx(&admission, net, 0, &[&grant])]).unwrap();
    assert!(with_ledger(&admission, |ledger| ledger
        .session(author(), 0)
        .unwrap()
        .is_some()));

    // The node prepares and signs the version 8 commitment and its pledge.
    let agent = super::training_input::agent(crate::local::jobs::principal_key(PRINCIPAL));
    let built = post("work/build", json!({"agent":agent}));
    assert_eq!(built["ok"], true, "{built}");
    let job = &built["data"]["job_id"];
    assert_eq!(
        post("jobs/status", json!({"job_id":job}))["data"]["state"],
        "complete"
    );
    let prepared = prepare();
    assert_eq!(prepared["ok"], true, "{prepared}");
    let prepared = &prepared["data"];
    let authority = prepared["authority"].as_str().expect("the node signed it");
    let commit = prepared["commit"].clone();
    let filed = post(
        "work/commit",
        json!({"commit":commit,"budget":budget(),"prepared":prepared["prepared"],
            "authority":authority}),
    );
    assert_eq!(filed["ok"], true, "{filed}");
    let id = commit["id"].as_str().unwrap().to_owned();
    let commit_id: Hash = *blake3::Hash::from_hex(&id).unwrap().as_bytes();
    let before = with_ledger(&admission, |ledger| ledger.spendable(author()).unwrap());
    produce_here(&admission, &[]).unwrap();
    let registered = with_ledger(&admission, |ledger| {
        assert_eq!(ledger.pledge(commit_id).unwrap().unwrap().principal, pledge);
        ledger.spendable(author()).unwrap()
    });
    assert_eq!(
        before - registered,
        pledge + prepared["fee"].as_str().unwrap().parse::<u128>().unwrap()
    );
    let landing = registered_landing(&admission, &id);

    // The node builds and signs the opening once its draw is checked, and
    // its producer lands the edit.
    let reveal = json!({"commit":id,"budget":budget()});
    let mut opened = None;
    while head(&admission) < landing {
        if opened.is_none() {
            let reply = post("work/reveal", reveal.clone());
            match reply["ok"].as_bool() {
                Some(true) => opened = Some((head(&admission), reply["data"]["id"].clone())),
                _ => assert_eq!(reply["error"]["code"], "missing-data", "{reply}"),
            }
        }
        produce_here(&admission, &[]).unwrap();
    }
    let (at, opening) = opened.expect("the node opened its commitment");
    assert!(at < landing, "opened at {at}");
    assert!(opening.as_str().is_some_and(|opening| opening.len() == 64));
    with_ledger(&admission, |ledger| {
        assert!(
            ledger
                .accepted_commit(commit_id)
                .unwrap()
                .is_some_and(|fact| fact.height == landing)
        );
    });
    let repeated = post("work/reveal", reveal);
    assert_ne!(repeated["ok"], true, "{repeated}");

    // The main key revokes the session; the node no longer signs.
    let revoke = AuthorityAction::RevokeSessionKey {
        account: author(),
        key_id: 0,
    }
    .encode_to_vec();
    produce_here(&admission, &[main_key_tx(&admission, net, 1, &[&revoke])]).unwrap();
    assert!(with_ledger(&admission, |ledger| ledger
        .session(author(), 0)
        .unwrap()
        .is_none()));
    assert_no_session(prepare);
}

/// The landing height of the registered commitment `id`.
fn registered_landing(admission: &Admission<Node>, id: &str) -> u64 {
    let status = admission
        .update(|_, node| {
            let pin = node.0.read(nacre_order::node::Select::Head).unwrap();
            let commit: Hash = *blake3::Hash::from_hex(id).unwrap().as_bytes();
            let registration = pin.registration(commit, &mut 2).unwrap();
            registration.registration.landing
        })
        .unwrap();
    assert!(status > head(admission));
    status
}
