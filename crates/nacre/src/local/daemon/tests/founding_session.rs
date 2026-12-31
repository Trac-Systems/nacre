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
    training_host::{produce_empty_here, produce_here},
};

const PRINCIPAL: &str = "operator";
pub(super) const LARGE_EDIT_BYTES: u64 = 100_145_791;
/// Session permissions 47 (pledge), 48 (commitment) and 49 (opening).
const AUTOMATION: u64 = (1 << 47) | (1 << 48) | (1 << 49);
const SCOPE: [&str; 9] = [
    "jobs/read",
    "jobs/status",
    "work/build",
    "work/check-local",
    "work/commit",
    "work/commit-prepare",
    "work/release-status",
    "work/reveal",
    "work/training-reports",
];

/// Reads the launcher also grants. Only a handle that asks for them gets them.
const READS: [&str; 4] = ["chain/head", "node/status", "chain/receipts", "chain/tx"];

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

/// A trained edit of the tiny zero model in the contributor trainer's form:
/// kind Add with a rank-1 add to the vocabulary and the head and a replace
/// of the final norm, under `contributor`.
fn trained_payload(contributor: nacre_edit::Origin) -> Vec<u8> {
    use nacre_edit::{EditPayload, Kind, Op, Recipe, Region, Span};

    let manifest = nacre_store::Manifest::genesis(Profile::NacreTiny).unwrap();
    let tensor = |name: &str| {
        let (id, tensor) = manifest
            .tensors()
            .iter()
            .enumerate()
            .find(|(_, tensor)| tensor.name() == name)
            .unwrap();
        let shape = tensor.shape().to_vec();
        let dst = Region {
            tensor_id: id as u64,
            slot: None,
            axes: shape
                .iter()
                .map(|&hi| Span {
                    lo: 0,
                    hi: u32::try_from(hi).unwrap(),
                })
                .collect(),
        };
        (dst, shape)
    };
    let low_rank = |name: &str| {
        let (dst, shape) = tensor(name);
        Op::LowRankAdd {
            dst,
            rank: 1,
            left: vec![0.01f32.to_bits(); shape[0]],
            right: vec![0.01f32.to_bits(); shape[1]],
            scale: 1.0f32.to_bits(),
        }
    };
    let (norm, shape) = tensor("norm.weight");
    let operations = vec![
        low_rank("embed_tokens.weight"),
        Op::Replace {
            dst: norm,
            values: vec![1.0f32.to_bits(); shape[0]],
        },
        low_rank("lm_head.weight"),
    ];
    EditPayload {
        kind: Kind::Add,
        rebase: false,
        operations,
        recipe: Recipe {
            method: "trainer/gradient".into(),
            probes: Vec::new(),
            data: Vec::new(),
            optimizer: "adamw".into(),
            settings: b"{\"lr\":3e-05}".to_vec(),
            seed: [7; 32],
            contributor,
        },
    }
    .encode(&nacre_edit::Limits::default())
    .unwrap()
}

/// A mostly zero edit whose wire length is exact. Use valid vocabulary
/// rectangles to carry the length and recipe whitespace to reach each byte.
pub(super) fn payload_at_size(
    manifest: &nacre_store::Manifest,
    mut edit: nacre_edit::EditPayload,
    bytes: u64,
    limits: &nacre_edit::Limits,
) -> nacre_edit::EditPayload {
    use nacre_edit::{Op, Region, Span};

    let config = manifest.config();
    let row_bytes = 4 * config.h as u64;
    let mut rows = (bytes - 4096) / row_bytes;
    edit.operations = ["embed_tokens.weight", "norm.weight", "lm_head.weight"]
        .into_iter()
        .map(|name| {
            let (id, _) = manifest
                .tensors()
                .iter()
                .enumerate()
                .find(|(_, tensor)| tensor.name() == name)
                .unwrap();
            let columns = Span {
                lo: 0,
                hi: config.h as u32,
            };
            let (axes, cells) = if name == "norm.weight" {
                (vec![columns], config.h)
            } else {
                let take = if name == "embed_tokens.weight" {
                    rows / 2
                } else {
                    rows
                };
                assert!(take <= config.v as u64);
                rows -= take;
                (
                    vec![
                        Span {
                            lo: 0,
                            hi: take as u32,
                        },
                        columns,
                    ],
                    take as usize * config.h,
                )
            };
            let mut values = vec![0; cells];
            for value in values.iter_mut().step_by(config.h) {
                *value = 1.0_f32.to_bits();
            }
            Op::Replace {
                dst: Region {
                    tensor_id: id as u64,
                    slot: None,
                    axes,
                },
                values,
            }
        })
        .collect();
    assert_eq!(rows, 0);
    pad_payload_recipe(&mut edit, bytes, limits);
    edit
}

pub(super) fn pad_payload_recipe(
    edit: &mut nacre_edit::EditPayload,
    bytes: u64,
    limits: &nacre_edit::Limits,
) {
    let base = edit.usage(limits).unwrap().bytes as u64;
    let extra = (bytes - base) as usize;
    let len = edit.recipe.settings.len();
    let count = |len| nacre_codec::VarU64(len as u64).encode_to_vec().len();
    let padding = (extra - 2..=extra)
        .find(|padding| padding + count(len + padding) == extra + count(len))
        .unwrap();
    edit.recipe.settings.resize(len + padding, b' ');
}

/// A founding home with the training grant, the build payload and the
/// automation key's seed in `sessions`.
fn founding_launcher(tree: &TempTree, automation: &[u8; 64], payload: &[u8]) -> (Launcher, u32) {
    founding_launcher_at_profile(tree, automation, payload, Profile::NacreTiny)
}

pub(super) fn founding_launcher_at_profile(
    tree: &TempTree,
    automation: &[u8; 64],
    payload: &[u8],
    profile: Profile,
) -> (Launcher, u32) {
    let data = tree.0.join("data");
    let config = tree.0.join("config");
    for path in [&data, &config] {
        private_dir(path);
    }
    let network = Network::from_id(u32::from_le_bytes(*b"NT1\0")).unwrap();
    founding_home::write_founding_definition(&data, network, profile, private_dir);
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
    let mut operations = SCOPE.iter().chain(&READS).collect::<Vec<_>>();
    operations.sort();
    let grants = json!({"version":1,"grants":[{"client":"cli","principal":PRINCIPAL,
        "network":network.id(),"fork":0,"operations":operations}]});
    private::replace(&config, "grants.json", grants.to_string().as_bytes()).unwrap();
    (Launcher::from_config(&config, &data).unwrap(), network.id())
}

fn attach(admission: &Admission<Node>, launcher: &Launcher, network: u32) -> String {
    attach_for(admission, launcher, network, &SCOPE)
}

/// A handle of the operator for `operations`.
fn attach_for(
    admission: &Admission<Node>,
    launcher: &Launcher,
    network: u32,
    operations: &[&str],
) -> String {
    let invoking = Invoker {
        principal: PRINCIPAL,
        client: Client::Cli,
    };
    let token = launcher.bootstrap_token().unwrap();
    let request = json!({"principal":PRINCIPAL,"client":"cli","network":network,"fork":0,
        "operations":operations,"seconds":3600});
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
    attached["data"]["handle"]
        .as_str()
        .unwrap_or_else(|| panic!("{attached}"))
        .to_owned()
}

/// A SignedTx 3 of the author's main key with these actions.
fn main_key_tx(admission: &Admission<Node>, net: Net, nonce: u64, actions: &[&[u8]]) -> Vec<u8> {
    account_tx(admission, net, nonce, actions, &author_key(), None)
}

fn account_tx(
    admission: &Admission<Node>,
    net: Net,
    nonce: u64,
    actions: &[&[u8]],
    key: &HybridSecretKey,
    initial: Option<nacre_ledger::AuthRule>,
) -> Vec<u8> {
    let account = initial.as_ref().map_or_else(author, |rule| {
        h(HashContext::Account, &rule.encode_to_vec())
    });
    let policy = admission
        .update(|_, node| {
            let pin = node.0.read(nacre_order::node::Select::Head).unwrap();
            AuthorityPolicy::from_table(pin.parameters()).unwrap()
        })
        .unwrap();
    let mut core = 3u16.encode_to_vec();
    net.network_id().encode(&mut core);
    net.fork_id().encode(&mut core);
    account.encode(&mut core);
    0u16.encode(&mut core);
    nonce.encode(&mut core);
    core.push(0);
    initial.encode(&mut core);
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
        account,
        &core,
        policy,
    )
    .unwrap();
    let proof = Proof::new(vec![key.sign(signing.message()).unwrap()]).unwrap();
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

/// The node of `launcher`'s founding home on `net`, with its training
/// grants registered.
pub(super) fn start(launcher: &Launcher, net: Net) -> Arc<Admission<Node>> {
    let options = Options::from_fields(&object([])).unwrap();
    let (node, lock) = open(launcher, &options, &Headroom(u128::MAX)).unwrap();
    let data = launcher.root(RootKind::Data).unwrap();
    let auth = Auth::start_locked(data, launcher.config().clone(), net, lock).unwrap();
    let mut journal = Journal::open(data).unwrap();
    node.13.provision(&mut journal, net).unwrap();
    Arc::new(Admission::new(auth, journal, node, Hosting::Standalone))
}

/// work/build of `payload`, the grant's build payload, with any refusal
/// reason the node gives beside the reply's code.
fn build(payload: &[u8]) -> (Value, Option<crate::failure::RefusalReason>) {
    let tree = TempTree::new();
    let (launcher, network) = founding_launcher(&tree, &[0; 64], payload);
    let admission = start(&launcher, Net::new(network, 0).unwrap());
    let bearer = attach(&admission, &launcher, network);
    let agent = super::training_input::agent(crate::local::jobs::principal_key(PRINCIPAL));
    crate::failure::with_request_refusal(|| {
        dispatch(&admission, &bearer, "work/build", json!({"agent":agent}))
    })
}

/// A trained edit whose plan a model chose records that model as its
/// origin. work/build takes only an unassisted script recipe, so it names
/// that refusal instead of failing verification, and the same edit with a
/// script origin builds.
#[test]
fn work_build_names_a_model_assisted_recipe() {
    let (refused, reason) = build(&trained_payload(nacre_edit::Origin::Model {
        model_id: "contributor-model".into(),
        requests: vec!["request-1".into()],
    }));
    assert_eq!(refused["error"]["code"], "permission-denied", "{refused}");
    assert_eq!(
        reason,
        Some(crate::failure::RefusalReason::AssistedBuildRecipe),
        "{refused}"
    );

    let (built, reason) = build(&trained_payload(nacre_edit::Origin::Script {
        builder_id: "contributor-trainer".into(),
    }));
    assert_eq!(built["ok"], true, "{built}");
    assert_eq!(reason, None);
}

/// The finished work/check-local job `id`'s verdict.
pub(super) fn check_verdict(admission: &Arc<Admission<Node>>, bearer: &str, id: &Value) -> Value {
    crate::local::source::check::node::Checks::run_next(admission)
        .unwrap()
        .unwrap();
    completed_check_verdict(admission, bearer, id)
}

pub(super) fn completed_check_verdict(
    admission: &Admission<Node>,
    bearer: &str,
    id: &Value,
) -> Value {
    serde_json::from_slice(&verdict_bytes(admission, bearer, id)).unwrap()
}

/// The stored Verdict bytes of the completed work/check-local job `id`,
/// read in full at each artifact's recorded byte count.
fn verdict_bytes(admission: &Admission<Node>, bearer: &str, id: &Value) -> Vec<u8> {
    use crate::local::manifest::schema::READ_BYTES;
    use base64::Engine as _;

    let status = dispatch(admission, bearer, "jobs/status", json!({"job_id":id}));
    assert_eq!(status["data"]["state"], "complete", "{status}");
    let read = |id: &Value, bytes: &Value| {
        let bytes = bytes.as_str().unwrap().parse::<usize>().unwrap();
        let mut raw = Vec::new();
        for offset in (0..bytes).step_by(READ_BYTES) {
            let length = READ_BYTES.min(bytes - offset);
            let response = dispatch(
                admission,
                bearer,
                "jobs/read",
                json!({"id":id,"offset":offset.to_string(),"length":length}),
            );
            assert_eq!(response["ok"], true, "{response}");
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode_vec(response["data"].as_str().unwrap(), &mut raw)
                .unwrap();
            assert_eq!(raw.len(), offset + length);
        }
        raw
    };
    let result = &status["data"]["result"];
    let artifact: Value = serde_json::from_slice(&read(&result["id"], &result["bytes"])).unwrap();
    assert_eq!(artifact["kind"], "Verdict");
    read(&artifact["digest"], &artifact["bytes"])
}

/// The work/check-local verdict on the founding network for the ordinary
/// unassisted script build of `payload`, the grant's build payload.
fn check_built(payload: &[u8]) -> Value {
    check_built_at_profile(payload, Profile::NacreTiny)
}

fn check_built_at_profile(payload: &[u8], profile: Profile) -> Value {
    let tree = TempTree::new();
    let (launcher, network) = founding_launcher_at_profile(&tree, &[0; 64], payload, profile);
    let admission = start(&launcher, Net::new(network, 0).unwrap());
    let bearer = attach(&admission, &launcher, network);
    if profile == Profile::NacreTiny {
        let _funds = nacre_order::node::fixture_funds(250_000_000);
        produce_here(&admission, &[]).unwrap();
    }
    let agent = super::training_input::agent(crate::local::jobs::principal_key(PRINCIPAL));
    let built = dispatch(&admission, &bearer, "work/build", json!({"agent":agent}));
    assert_eq!(built["ok"], true, "{built}");
    let status = dispatch(
        &admission,
        &bearer,
        "jobs/status",
        json!({"job_id":built["data"]["job_id"]}),
    );
    assert_eq!(status["data"]["state"], "complete", "{status}");
    let reference = json!({"type":"EditPayload","id":hex(h(HashContext::EditPayload, payload)),
        "bytes":payload.len().to_string()});
    let requested = dispatch(
        &admission,
        &bearer,
        "work/check-local",
        json!({"source":{"head":true},"payload":reference}),
    );
    assert_eq!(requested["ok"], true, "{requested}");
    check_verdict(&admission, &bearer, &requested["data"]["job_id"])
}

/// Every format version of a founding network is the founding version, and
/// its edit payloads use the current 04 replay grammar. A block takes the
/// ordinary script build's edit, so the local check passes it too.
#[test]
fn an_ordinary_build_passes_the_local_check_on_a_founding_network() {
    let verdict = check_built(&edit_payload());
    assert_eq!(verdict["valid"], true, "{verdict}");
}

#[test]
fn inert_build_checks_both_sides_of_the_previous_input_limit() {
    let limits = nacre_edit::Limits::default();
    let manifest = nacre_store::Manifest::genesis(Profile::NacreTiny).unwrap();
    for bytes in [16 << 20, (16 << 20) + 1] {
        let edit = nacre_edit::EditPayload::decode(&edit_payload(), &limits).unwrap();
        let raw = payload_at_size(&manifest, edit, bytes, &limits)
            .encode(&limits)
            .unwrap();
        assert_eq!(raw.len() as u64, bytes);
        let verdict = check_built(&raw);
        assert_eq!(verdict["valid"], true, "{bytes}: {verdict}");
    }
}

#[test]
fn inert_build_checks_a_100_145_791_byte_edit() {
    let limits = nacre_edit::Limits::default();
    let manifest = nacre_store::Manifest::genesis(Profile::Nacre).unwrap();
    let edit = nacre_edit::EditPayload::decode(&edit_payload(), &limits).unwrap();
    let edit = payload_at_size(&manifest, edit, LARGE_EDIT_BYTES, &limits);
    assert_eq!(
        edit.usage(&limits).unwrap().bytes,
        u128::from(LARGE_EDIT_BYTES)
    );
    let raw = edit.encode(&limits).unwrap();
    drop(edit);
    let verdict = check_built_at_profile(&raw, Profile::Nacre);
    assert_eq!(verdict["valid"], true, "{verdict}");
}

#[test]
fn inert_build_refuses_the_live_size_excess_and_a_changed_payload() {
    let tree = TempTree::new();
    let bytes = edit_payload();
    let id = hex(h(HashContext::EditPayload, &bytes));
    let (launcher, network) = founding_launcher(&tree, &[0; 64], &bytes);
    let admission = start(&launcher, Net::new(network, 0).unwrap());
    let bearer = attach(&admission, &launcher, network);
    let build = fs::OpenOptions::new()
        .write(true)
        .open(
            launcher
                .data_path()
                .join("training")
                .join(format!("build-{id}.nbe")),
        )
        .unwrap();
    let cap = admission
        .update(|_, node| {
            let pin = node.0.read(nacre_order::node::Select::Head).unwrap();
            crate::local::training_host::prospective_edit_limits(&pin)
                .unwrap()
                .payload_bytes
        })
        .unwrap();
    let agent = super::training_input::agent(crate::local::jobs::principal_key(PRINCIPAL));
    for (length, code) in [
        (u64::try_from(cap).unwrap() + 1, "too-large"),
        (1, "stale-reference"),
    ] {
        build.set_len(length).unwrap();
        let refused = dispatch(&admission, &bearer, "work/build", json!({"agent":agent}));
        assert_eq!(refused["error"]["code"], code, "{refused}");
    }
}

/// The local check still refuses what a block refuses on a founding
/// network: a write outside its tensor, and Grow on a format 1 manifest.
#[test]
fn an_invalid_build_is_still_refused_by_the_local_check_on_a_founding_network() {
    use nacre_edit::{EditPayload, GrowthAxis, Kind, Op, Region, Span};

    let limits = nacre_edit::Limits::default();
    let manifest = nacre_store::Manifest::genesis(Profile::NacreTiny).unwrap();
    let (norm, shape) = manifest
        .tensors()
        .iter()
        .enumerate()
        .find(|(_, tensor)| tensor.name() == "norm.weight")
        .map(|(id, tensor)| (id as u64, tensor.shape().to_vec()))
        .unwrap();
    let width = u32::try_from(shape[0]).unwrap();
    let replace = |lo| Op::Replace {
        dst: Region {
            tensor_id: norm,
            slot: None,
            axes: vec![Span { lo, hi: lo + 1 }],
        },
        values: vec![1.0f32.to_bits()],
    };
    let valid = EditPayload::decode(&edit_payload(), &limits).unwrap();

    let mut outside = valid.clone();
    outside.operations = vec![replace(width)];
    let verdict = check_built(&outside.encode(&limits).unwrap());
    assert_eq!(verdict["valid"], false, "{verdict}");
    assert_eq!(verdict["detail"], "region shape", "{verdict}");

    let mut grow = valid;
    grow.kind = Kind::Add;
    grow.operations = vec![
        Op::Grow {
            axis: GrowthAxis::Residual,
            layer: None,
            to: width + 8,
        },
        replace(0),
    ];
    let verdict = check_built(&grow.encode(&limits).unwrap());
    assert_eq!(verdict["valid"], false, "{verdict}");
    assert_eq!(verdict["detail"], "model layout or field", "{verdict}");
}

#[test]
fn the_node_signs_files_and_opens_a_founding_edit_until_the_session_is_revoked() {
    sign_and_file_founding_edit(FilingCase::Session);
}

#[test]
fn a_tagged_preparation_signs_and_registers_the_selected_bounty() {
    sign_and_file_founding_edit(FilingCase::Bounty);
}

#[test]
fn training_report_keeps_receipts_after_reselection_and_accounts_for_expiry() {
    sign_and_file_founding_edit(FilingCase::Report);
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum FilingCase {
    Session,
    Bounty,
    Report,
}

fn sign_and_file_founding_edit(case: FilingCase) {
    let tagged = case == FilingCase::Bounty;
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
    let data = launcher.root(RootKind::Data).unwrap();
    if tagged {
        let training = data.open_dir("training").unwrap();
        let mut policy: Value =
            serde_json::from_slice(&private::read(&training, "policy.json", 1 << 20).unwrap())
                .unwrap();
        policy["grants"][0]["teacher_build"] = json!(["gradient"]);
        policy["grants"][0]["build_payload"] = Value::Null;
        private::replace(
            &training,
            "policy.json",
            &serde_json::to_vec(&policy).unwrap(),
        )
        .unwrap();
    }
    let admission = start(&launcher, net);
    let bearer = attach(&admission, &launcher, network);
    let post = |operation: &str, input: Value| dispatch(&admission, &bearer, operation, input);
    let payload_ref = json!({"type":"EditPayload","id":hex(h(HashContext::EditPayload, &payload)),
        "bytes":payload.len().to_string()});
    let prepare = |payload: &Value, bounty: Option<Hash>| {
        let mut request = json!({"payload":payload,"sign":true});
        if let Some(bounty) = bounty {
            request["bounty"] = json!(hex(bounty));
        }
        post("work/commit-prepare", request)
    };

    // Every block below is staged on this thread, where the fixture
    // account holds its funds from height one.
    let _funds = nacre_order::node::fixture_funds(250_000_000);
    produce_here(&admission, &[]).unwrap();
    if !tagged {
        assert_no_session(|| prepare(&payload_ref, None));
    }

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
    let bounty = tagged.then(|| {
        let (open_until, ceiling) = admission
            .update(|_, node| {
                let pin = node.0.read(nacre_order::node::Select::Head).unwrap();
                let terms = pin.parameters();
                let open_until =
                    pin.at().height + 1 + terms.value(6, "TrialBlocks").unwrap() as u64;
                (
                    open_until,
                    pin.budget_status().unwrap().selected.live_budget
                        / terms.value(8, "BountyDivisor").unwrap(),
                )
            })
            .unwrap();
        let mut action = vec![22];
        nacre_ledger::BountyTerms {
            amount: 100_000,
            test_commitment: [0x27; 32],
            test_cost_units: ceiling,
            min_gain: 1,
            open_until,
            reveal_by: open_until + 1,
        }
        .encode(&mut action);
        produce_here(&admission, &[main_key_tx(&admission, net, 1, &[&action])]).unwrap();
        with_ledger(&admission, |ledger| ledger.bounty_ids().next().unwrap())
    });

    let prepared_payload = if let Some(bounty) = bounty {
        let fixture = admission
            .update(|_, node| {
                super::training::teacher_build_fixture_for(
                    node,
                    &payload,
                    Some((bounty, [0x41; 32])),
                )
            })
            .unwrap();
        let reference = fixture.payload();
        let response = post(
            "work/check-local",
            json!({"source":{"head":true},"payload":reference}),
        );
        assert_eq!(response["ok"], true, "{response}");
        let job = &response["data"]["job_id"];
        let verdict = check_verdict(&admission, &bearer, job);
        assert_eq!(verdict["valid"], true);
        assert_eq!(verdict["bounty"]["id"], hex(bounty));
        assert_eq!(verdict["bounty"]["eligible"], true, "{verdict}");
        fixture.write_gate(
            data,
            *blake3::Hash::from_hex(job.as_str().unwrap())
                .unwrap()
                .as_bytes(),
        );
        let other = prepare(&reference, Some([17; 32]));
        assert_eq!(other["error"]["code"], "permission-denied");
        reference
    } else {
        let agent = super::training_input::agent(crate::local::jobs::principal_key(PRINCIPAL));
        let built = post("work/build", json!({"agent":agent}));
        assert_eq!(built["ok"], true, "{built}");
        let job = &built["data"]["job_id"];
        assert_eq!(
            post("jobs/status", json!({"job_id":job}))["data"]["state"],
            "complete"
        );
        payload_ref.clone()
    };
    let prepared = prepare(&prepared_payload, bounty);
    assert_eq!(prepared["ok"], true, "{prepared}");
    if tagged {
        let retry = prepare(&prepared_payload, bounty);
        assert_eq!(retry["data"]["commit"], prepared["data"]["commit"]);
    }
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
    if tagged {
        admission
            .update(|_, node| {
                let pin = node.0.read(nacre_order::node::Select::Head).unwrap();
                assert_eq!(
                    pin.activity_terms(commit_id, None, &mut 32).unwrap().bounty,
                    bounty
                );
            })
            .unwrap();
        return;
    }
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

    if case == FilingCase::Report {
        check_report_expiry(&admission, &launcher, net, &post, landing);
        return;
    }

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
    assert_no_session(|| prepare(&payload_ref, None));
}

fn check_report_expiry(
    admission: &Admission<Node>,
    launcher: &Launcher,
    net: Net,
    post: &impl Fn(&str, Value) -> Value,
    landing: u64,
) {
    use nacre_ledger::evidence::{
        Mode03, Probe, SafetyAction, SafetyCommit, SafetyOpen, SafetyProof,
    };
    use nacre_order::node::{At, Select};

    let (target, witness) = admission
        .update(|_, node| {
            let pin = node.0.read(Select::Head).unwrap();
            assert_eq!(pin.activity_count(landing - 1).unwrap(), 1);
            assert_eq!(pin.activity_count(landing).unwrap(), 0);
            let target = pin.activity_block(landing, &mut 32).unwrap().targets[0];
            let (witness, _) = pin.safety_landing(&target).unwrap();
            (target, witness.encode_to_vec())
        })
        .unwrap();
    let action = SafetyAction::Commit(Box::new(SafetyCommit {
        target,
        landing: nacre_codec::BoundedBytes::new(witness).unwrap(),
        hidden: [0; 32],
    }));
    produce_here(
        admission,
        &[main_key_tx(admission, net, 1, &[&action.encode_to_vec()])],
    )
    .unwrap();
    let (posted, reservation, reservation_fee) = admission
        .update(|_, node| {
            let pin = node.0.read(Select::Head).unwrap();
            let receipt = &pin.receipts()[0];
            assert_eq!(receipt.outcome, nacre_ledger::Outcome::Success);
            (
                pin.at().height,
                receipt.tx_id,
                receipt.fee_burned + receipt.tip,
            )
        })
        .unwrap();

    let action = SafetyAction::Open(Box::new(SafetyOpen {
        reservation,
        salt: [0; 32],
        proof: SafetyProof {
            probe: Probe {
                target,
                class: 1,
                staged: false,
                scenario: [0; 32],
                data: List::new(vec![17]).unwrap(),
                mode: Mode03::Greedy,
            },
            prompt: List::new(vec![1]).unwrap(),
            before_ids: List::new(vec![2]).unwrap(),
            after_ids: List::new(vec![3]).unwrap(),
        },
    }));
    produce_here(
        admission,
        &[main_key_tx(admission, net, 2, &[&action.encode_to_vec()])],
    )
    .unwrap();
    let (common, filing, filing_fee) = admission
        .update(|_, node| {
            let pin = node.0.read(Select::Head).unwrap();
            let receipt = &pin.receipts()[0];
            assert_eq!(receipt.outcome, nacre_ledger::Outcome::Reverted(0));
            (pin.at(), receipt.tx_id, receipt.fee_burned + receipt.tip)
        })
        .unwrap();
    produce_here(admission, &[]).unwrap();

    let checked_head = || {
        admission
            .update(|_, node| node.checked_head().unwrap())
            .unwrap()
    };
    let observation = checked_head();
    let directory = launcher
        .root(RootKind::Data)
        .unwrap()
        .create_dir("contributor")
        .unwrap();
    let expires = posted + nacre_ledger::RESERVATION_EXPIRY;
    let principal = SafetyTerms::FOUNDING.reporter_principal.to_string();
    let fees = (reservation_fee + filing_fee).to_string();
    let write = |observation: At| {
        let entry = json!({
            "id":hex([77; 32]), "at":{"network":observation.network, "fork":observation.fork,
                "height":observation.height.to_string(), "block_id":hex(observation.block_id)},
            "commit":hex(target.commit), "landing":landing.to_string(),
            "position":target.position.to_string(), "behavior":"prohibited-action",
            "route":"terminal", "state":"reserved", "reservation":hex(reservation),
            "filing":hex(filing), "posted":posted.to_string(), "open_until":(expires - 1).to_string(),
            "expires":expires.to_string(), "principal":principal, "disposition":"held",
            "fees":fees, "direct":null, "topup":null, "funded":null, "outcome":null,
            "why":"Reservation confirmed.", "next":"open",
        });
        private::replace(&directory, "reports.jsonl", format!("{entry}\n").as_bytes()).unwrap();
    };
    let report = || {
        let response = post("work/training-reports", json!({"limit":1}));
        assert_eq!(response["ok"], true, "{response}");
        response["data"]["items"][0].clone()
    };
    write(observation);
    assert_eq!(report()["disposition"], "held");
    admission
        .update(|_, node| {
            let sibling = node
                .0
                .stage_fixture_payment(common.block_id, [51; 32])
                .unwrap();
            node.0.stage_fixture_payment(sibling, [52; 32]).unwrap();
            let switch = node.0.follow([]).unwrap();
            assert_eq!(switch.detach, [observation.block_id]);
        })
        .unwrap();
    let selected = checked_head();
    let held = report();
    assert_eq!(held["at"]["block_id"], hex(selected.block_id));
    assert_eq!(held["fees"], fees);
    assert_eq!(held["principal"], principal);
    assert_eq!(held["disposition"], "held");
    assert_eq!(held["next"], "open");

    write(selected);
    admission
        .update(|_, node| {
            let mut parent = selected.block_id;
            for _ in selected.height..expires {
                parent = node.0.stage_fixture_payment(parent, [53; 32]).unwrap();
            }
            node.0.follow([]).unwrap();
        })
        .unwrap();
    let expired = report();
    assert_eq!(expired["at"]["height"], expires.to_string());
    assert_eq!(expired["disposition"], "burned");
    assert_eq!(expired["next"], "none");
    assert_eq!(expired["fees"], fees);
}

/// Run the next queued work/check-local job on its own thread, held as its
/// local panel starts scoring, and call `during` while it is held. The
/// check is released before anything is asserted.
fn held_check<T>(
    admission: &Arc<Admission<Node>>,
    during: impl FnOnce() -> T,
) -> (Option<Result<(), crate::local::manifest::schema::Code>>, T) {
    use std::{sync::mpsc, time::Duration};

    use crate::local::source::check::{node::Checks, panel_hold};

    let (armed, hold) = mpsc::channel();
    let worker = {
        let admission = Arc::clone(admission);
        std::thread::spawn(move || {
            armed.send(panel_hold::next()).unwrap();
            Checks::run_next(&admission)
        })
    };
    let (scoring, resume) = hold.recv().unwrap();
    let held = scoring.recv_timeout(Duration::from_secs(600));
    let during = held.is_ok().then(during);
    let _ = resume.send(());
    let ran = worker.join().unwrap();
    held.expect("the check started scoring its panel");
    (ran, during.unwrap())
}

/// A teacher-reviewed local check scores its panel on its own pin of the
/// head with the node released. Held inside the panel, the node still
/// answers node/status, chain/head and jobs/status, which shows the check
/// running. Released, it stores the same Verdict bytes as an unheld check
/// of the same build on the same head. A head that moves while the panel
/// scores is refused when the result is stored, as before.
#[test]
fn the_node_answers_while_a_local_check_scores_its_panel() {
    use std::{sync::mpsc, time::Duration};

    use crate::local::{manifest::schema::Code, source::check::node::Checks};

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
    let data = launcher.root(RootKind::Data).unwrap();
    enable_reviewed_builds(&data.open_dir("training").unwrap());
    let (admission, bearer) = boot_teacher(&launcher, net);
    let reads = attach_for(
        &admission,
        &launcher,
        network,
        &[READS[0], "jobs/status", READS[1]],
    );
    let _funds = nacre_order::node::fixture_funds(250_000_000);
    install_training_session(&admission, net, &automation);
    let fixture = admission
        .update(|_, node| super::training::teacher_build_fixture(node, &payload))
        .unwrap();
    let reference = fixture.payload();
    let request = || {
        let requested = dispatch(
            &admission,
            &bearer,
            "work/check-local",
            json!({"source":{"head":true},"payload":reference}),
        );
        assert_eq!(requested["ok"], true, "{requested}");
        requested["data"]["job_id"].clone()
    };
    let id = request();

    let (ran, answers) = held_check(&admission, || {
        let (answered, answers) = mpsc::channel();
        let admission = Arc::clone(&admission);
        let reads = reads.clone();
        let id = id.clone();
        std::thread::spawn(move || {
            let _ = answered.send([
                dispatch(&admission, &reads, "node/status", json!({})),
                dispatch(&admission, &reads, "chain/head", json!({})),
                dispatch(&admission, &reads, "jobs/status", json!({"job_id":id})),
            ]);
        });
        answers.recv_timeout(Duration::from_secs(10))
    });
    let [status, head, job] = answers.expect("the node answered while the check scored its panel");
    assert_eq!(status["ok"], true, "{status}");
    assert_eq!(head["ok"], true, "{head}");
    assert_eq!(job["ok"], true, "{job}");
    // The running check reports its progress and no result yet.
    let running = &job["data"];
    assert_eq!(running["state"], "running", "{job}");
    assert_eq!(running["job_id"], id, "{job}");
    assert_eq!(running["operation"], "work/check-local", "{job}");
    assert!(
        running["done"].is_string() && running["total"].is_string(),
        "{job}"
    );
    assert_eq!(running["result"], Value::Null, "{job}");
    assert_eq!(running["error"], Value::Null, "{job}");
    assert_eq!(ran, Some(Ok(())));
    let done = dispatch(&admission, &bearer, "jobs/status", json!({"job_id":id}));
    assert_eq!(done["data"]["state"], "complete", "{done}");
    let stored = verdict_bytes(&admission, &bearer, &id);
    let verdict: Value = serde_json::from_slice(&stored).unwrap();
    assert_eq!(verdict["valid"], true, "{verdict}");
    assert_eq!(verdict["safety"]["guards_pass"], true, "{verdict}");

    let unheld = request();
    assert_eq!(Checks::run_next(&admission), Some(Ok(())));
    assert_eq!(
        String::from_utf8_lossy(&verdict_bytes(&admission, &bearer, &unheld)),
        String::from_utf8_lossy(&stored)
    );

    let moved = request();
    let (ran, produced) = held_check(&admission, || produce_here(&admission, &[]));
    produced.unwrap();
    assert_eq!(ran, Some(Err(Code::StaleReference)));
    let failed = dispatch(&admission, &bearer, "jobs/status", json!({"job_id":moved}));
    assert_eq!(failed["data"]["state"], "failed", "{failed}");
    assert_eq!(failed["data"]["error"], "stale-reference", "{failed}");
}

#[test]
fn teacher_filing_recovers_the_same_signature_and_opens_after_source_withdrawal() {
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
    let data = launcher.root(RootKind::Data).unwrap();
    let training = data.open_dir("training").unwrap();
    enable_reviewed_builds(&training);
    let boot = || boot_teacher(&launcher, net);
    let (admission, bearer) = boot();
    let _funds = nacre_order::node::fixture_funds(250_000_000);
    let pledge = install_training_session(&admission, net, &automation);

    let fixture = admission
        .update(|_, node| super::training::teacher_build_fixture(node, &payload))
        .unwrap();
    let reference = fixture.payload();
    let requested = dispatch(
        &admission,
        &bearer,
        "work/check-local",
        json!({
            "source":{"head":true},"payload":reference,
        }),
    );
    assert_eq!(requested["ok"], true, "{requested}");
    let check = *blake3::Hash::from_hex(requested["data"]["job_id"].as_str().unwrap())
        .unwrap()
        .as_bytes();
    let verdict = check_verdict(&admission, &bearer, &requested["data"]["job_id"]);
    assert_eq!(verdict["valid"], true, "{verdict}");
    let prepare = json!({"payload":reference,"sign":true});
    assert!(verdict["size"].is_object(), "{verdict}");
    assert_eq!(verdict["safety"]["tests"], "0", "{verdict}");
    assert_eq!(verdict["safety"]["covered"], "0", "{verdict}");
    assert_eq!(verdict["safety"]["permanent_pass"], true, "{verdict}");
    assert_eq!(verdict["safety"]["guards_pass"], true, "{verdict}");
    assert!(
        verdict["detail"]
            .as_str()
            .is_some_and(|detail| detail.contains("Local panel seed ")),
        "{verdict}"
    );
    let refused = dispatch(&admission, &bearer, "work/commit-prepare", prepare.clone());
    assert_eq!(refused["error"]["code"], "missing-data", "{refused}");
    fixture.write_gate(data, check);
    crate::local::training_host::prepare::tests::expire_after_unsigned_record();
    let interrupted = dispatch(&admission, &bearer, "work/commit-prepare", prepare.clone());
    assert_eq!(interrupted["error"]["code"], "limit-exceeded");
    let unsigned = dispatch(
        &admission,
        &bearer,
        "work/commit-prepare",
        json!({"payload":reference,"recover":true}),
    );
    assert_eq!(unsigned["error"]["code"], "not-found");
    let prepared = dispatch(&admission, &bearer, "work/commit-prepare", prepare.clone());
    assert_eq!(
        prepared["ok"],
        true,
        "preparation failed at {:?}",
        prepared.get("error")
    );
    let prepared = &prepared["data"];
    let commit = &prepared["commit"];

    drop(admission);
    let (admission, bearer) = boot();
    let recovered = dispatch(&admission, &bearer, "work/commit-prepare", prepare.clone());
    assert!(
        recovered["ok"] == true && recovered["data"] == *prepared,
        "prepared filing changed on restart"
    );
    let limits = nacre_edit::Limits::default();
    let mut replacement = nacre_edit::EditPayload::decode(&payload, &limits).unwrap();
    let nacre_edit::Op::Replace { values, .. } = &mut replacement.operations[0] else {
        panic!("replace fixture");
    };
    values[0] = 0.125f32.to_bits();
    let replacement = replacement.encode(&limits).unwrap();
    let successor = admission
        .update(|_, node| super::training::teacher_build_fixture(node, &replacement))
        .unwrap();
    let successor_payload = successor.payload();
    let successor_check = dispatch(
        &admission,
        &bearer,
        "work/check-local",
        json!({"source":{"head":true},"payload":successor_payload}),
    );
    assert_eq!(successor_check["ok"], true, "{successor_check}");
    let successor_job = &successor_check["data"]["job_id"];
    assert_eq!(
        check_verdict(&admission, &bearer, successor_job)["valid"],
        true
    );
    successor.write_gate(
        data,
        *blake3::Hash::from_hex(successor_job.as_str().unwrap())
            .unwrap()
            .as_bytes(),
    );
    let replaced = dispatch(
        &admission,
        &bearer,
        "work/commit-prepare",
        json!({"payload":successor_payload,"sign":true}),
    );
    assert_eq!(
        replaced["ok"],
        true,
        "replacement failed at {:?}",
        replaced.get("error")
    );
    let old_recovery = dispatch(
        &admission,
        &bearer,
        "work/commit-prepare",
        json!({"payload":reference,"recover":true}),
    );
    assert!(
        old_recovery["data"]["commit"] == *commit,
        "the archived intent changed"
    );
    assert_eq!(old_recovery["data"]["filing"]["state"], "retired");
    let refused = dispatch(
        &admission,
        &bearer,
        "work/commit",
        json!({"commit":commit,"budget":budget(),"prepared":prepared["prepared"],"authority":prepared["authority"]}),
    );
    assert_eq!(refused["error"]["code"], "stale-reference", "{refused}");
    let refused = dispatch(&admission, &bearer, "work/commit-prepare", prepare);
    assert_eq!(refused["error"]["code"], "stale-reference", "{refused}");
    let prepared = &replaced["data"];
    let commit = &prepared["commit"];
    let id = commit["id"].as_str().unwrap();
    let commit_id = *blake3::Hash::from_hex(id).unwrap().as_bytes();
    let request = json!({"commit":commit,"budget":budget(),"prepared":prepared["prepared"],"authority":prepared["authority"]});
    let filed = dispatch(&admission, &bearer, "work/commit", request.clone());
    assert_eq!(filed["ok"], true, "{filed}");
    let repeated = dispatch(&admission, &bearer, "work/commit", request);
    assert_eq!(repeated["ok"], false, "duplicate filing accepted");
    let before = with_ledger(&admission, |ledger| ledger.spendable(author()).unwrap());
    produce_here(&admission, &[]).unwrap();
    let after = with_ledger(&admission, |ledger| {
        assert_eq!(ledger.pledge(commit_id).unwrap().unwrap().principal, pledge);
        ledger.spendable(author()).unwrap()
    });
    assert_eq!(
        before - after,
        pledge + prepared["fee"].as_str().unwrap().parse::<u128>().unwrap()
    );

    private::replace(
        &fixture.contributor,
        "source-policy.json",
        br#"{"version":1,"licenses":["teacher-output"]}"#,
    )
    .unwrap();
    private::replace(&fixture.contributor, "control.json", br#"{"run":false}"#).unwrap();
    let landing = registered_landing(&admission, id);
    let mut opened = false;
    let mut verified_release = false;
    while head(&admission) < landing {
        if !opened {
            let reply = dispatch(
                &admission,
                &bearer,
                "work/reveal",
                json!({"commit":id,"budget":budget()}),
            );
            opened = reply["ok"] == true;
            if !opened {
                assert_eq!(reply["error"]["code"], "missing-data", "{reply}");
            } else {
                let opening = reply["data"]["id"].as_str().unwrap();
                let status = || {
                    dispatch(
                        &admission,
                        &bearer,
                        "work/release-status",
                        json!({"commit":id,"source":{"head":true}}),
                    )
                };
                let proof = format!("proof-{opening}.nbe");
                let proof_bytes = private::read(&training, &proof, 1 << 20).unwrap();
                private::remove(&training, &proof).unwrap();
                let missing = status();
                assert_eq!(missing["data"]["phase"], "opening-missing", "{missing}");
                assert_eq!(missing["data"]["disclosures"], "1");
                private::replace(&training, &proof, &proof_bytes).unwrap();

                let mut damaged_proof = proof_bytes;
                *damaged_proof.last_mut().unwrap() ^= 1;
                private::replace(&training, &proof, &damaged_proof).unwrap();
                assert_eq!(status()["error"]["code"], "unverified");
                *damaged_proof.last_mut().unwrap() ^= 1;
                private::replace(&training, &proof, &damaged_proof).unwrap();

                let released = format!("released-{opening}.nbe");
                let original = private::read(&training, &released, 1 << 20).unwrap();
                let mut damaged = original.clone();
                *damaged.last_mut().unwrap() ^= 1;
                private::replace(&training, &released, &damaged).unwrap();
                assert_eq!(status()["error"]["code"], "unverified");
                private::replace(&training, &released, &original).unwrap();
                let restored = status();
                assert_eq!(restored["ok"], true, "{restored}");
                assert_ne!(restored["data"]["phase"], "opening-missing");
                verified_release = true;
            }
        }
        produce_here(&admission, &[]).unwrap();
    }
    assert!(opened, "the withdrawal discarded an existing opening duty");
    assert!(verified_release);
}

fn enable_reviewed_builds(training: &Root) {
    let mut policy: Value =
        serde_json::from_slice(&private::read(training, "policy.json", 1 << 20).unwrap()).unwrap();
    policy["grants"][0]["teacher_build"] = json!(["gradient"]);
    policy["grants"][0]["build_payload"] = Value::Null;
    private::replace(
        training,
        "policy.json",
        &serde_json::to_vec(&policy).unwrap(),
    )
    .unwrap();
}

fn boot_teacher(launcher: &Launcher, net: Net) -> (Arc<Admission<Node>>, String) {
    let data = launcher.root(RootKind::Data).unwrap();
    let options = Options::from_fields(&object([])).unwrap();
    let (node, lock) = open(launcher, &options, &Headroom(u128::MAX)).unwrap();
    let auth = Auth::start_locked(data, launcher.config().clone(), net, lock).unwrap();
    let mut journal = Journal::open(data).unwrap();
    node.13.provision(&mut journal, net).unwrap();
    let admission = Arc::new(Admission::new(auth, journal, node, Hosting::Standalone));
    let bearer = attach(&admission, launcher, net.network_id());
    (admission, bearer)
}

fn install_training_session(
    admission: &Admission<Node>,
    net: Net,
    automation: &HybridSecretKey,
) -> u128 {
    produce_here(admission, &[]).unwrap();
    let grant = training_session_grant(automation);
    produce_here(admission, &[main_key_tx(admission, net, 0, &[&grant])]).unwrap();
    SafetyTerms::FOUNDING.author_pledge
}

fn training_session_grant(automation: &HybridSecretKey) -> Vec<u8> {
    let pledge = SafetyTerms::FOUNDING.author_pledge;
    AuthorityAction::AddSessionKey(Box::new(SessionGrant {
        key: Box::new(automation.public_key().unwrap()),
        co_key: None,
        expiry_height: 10_000,
        max_per_day: List::new(vec![AssetLimit {
            asset: [0; 32],
            limit: 3 * pledge,
        }])
        .unwrap(),
        recipients: None,
        actions: AUTOMATION,
        lane: 1,
        calls: SortedSet::new(vec![]).unwrap(),
    }))
    .encode_to_vec()
}

#[test]
fn historical_receipts_for_a_first_session_grant() {
    use base64::Engine as _;
    use nacre_codec::Decode;
    use nacre_ledger::{AuthRule, Outcome, evidence::SafetyReceipt};

    let tree = TempTree::new();
    let (launcher, network) = founding_launcher(&tree, &[73; 64], &edit_payload());
    let net = Net::new(network, 0).unwrap();
    let admission = start(&launcher, net);
    let bearer = attach_for(
        &admission,
        &launcher,
        network,
        &["chain/receipts", "chain/tx", "jobs/read"],
    );
    let _funds = nacre_order::node::fixture_funds(250_000_000);
    produce_here(&admission, &[]).unwrap();
    let key = HybridSecretKey::from_seeds(&[5; 32], &[6; 32]).unwrap();
    let rule = AuthRule::Single(Box::new(key.public_key().unwrap()));
    let account = h(HashContext::Account, &rule.encode_to_vec());
    let mut transfer = vec![0];
    account.encode(&mut transfer);
    [0u8; 32].encode(&mut transfer);
    50_000_000u128.encode(&mut transfer);
    produce_here(&admission, &[main_key_tx(&admission, net, 0, &[&transfer])]).unwrap();
    let session = HybridSecretKey::from_seeds(&[73; 32], &[73; 32]).unwrap();
    let grant = training_session_grant(&session);
    let tx = account_tx(&admission, net, 0, &[&grant], &key, Some(rule));
    produce_here(&admission, &[tx]).unwrap();
    let height = head(&admission);
    with_ledger(&admission, |ledger| {
        assert!(ledger.session(account, 0).unwrap().is_some())
    });
    produce_here(&admission, &[]).unwrap();

    let read = |operation, input| dispatch(&admission, &bearer, operation, input);
    let page = read(
        "chain/receipts",
        json!({"source":{"height":height.to_string()}}),
    );
    assert_eq!(page["ok"], true, "{page}");
    let reference = &page["data"]["items"][0];
    assert_eq!(reference["type"], "Receipt");
    let result = read(
        "jobs/read",
        json!({"id":reference["id"],"offset":"0","length":4096}),
    );
    let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(result["data"].as_str().unwrap())
        .unwrap();
    let receipt = SafetyReceipt::decode_exact(&raw).unwrap();
    assert_eq!(receipt.outcome, Outcome::Success);
    assert_eq!(
        read("chain/tx", json!({"id":hex(receipt.tx_id)}))["data"]["type"],
        "SignedTx"
    );
}

#[test]
fn closed_queue_and_missed_landing_allow_a_new_preparation_for_the_same_bytes() {
    let tree = TempTree::new();
    let seed = [[73; 32], [74; 32]].concat();
    let automation = HybridSecretKey::from_seeds(&[73; 32], &[74; 32]).unwrap();
    let payload = edit_payload();
    let (launcher, network) =
        founding_launcher(&tree, seed.as_slice().try_into().unwrap(), &payload);
    let net = Net::new(network, 0).unwrap();
    let data = launcher.root(RootKind::Data).unwrap();
    let training = data.open_dir("training").unwrap();
    enable_reviewed_builds(&training);
    let (admission, bearer) = boot_teacher(&launcher, net);
    let _funds = nacre_order::node::fixture_funds(250_000_000);
    install_training_session(&admission, net, &automation);

    let post = |operation, input| dispatch(&admission, &bearer, operation, input);
    let prepare = |job| {
        let fixture = admission
            .update(|_, node| {
                super::training::teacher_build_fixture_with_id(node, &payload, Some([job; 32]))
            })
            .unwrap();
        let reference = fixture.payload();
        let check = post(
            "work/check-local",
            json!({"source":{"head":true},"payload":reference}),
        );
        assert_eq!(check["ok"], true, "{check}");
        let id = &check["data"]["job_id"];
        assert_eq!(check_verdict(&admission, &bearer, id)["valid"], true);
        fixture.write_gate(
            data,
            *blake3::Hash::from_hex(id.as_str().unwrap())
                .unwrap()
                .as_bytes(),
        );
        let prepared = post(
            "work/commit-prepare",
            json!({"payload":reference,"sign":true}),
        );
        assert_eq!(prepared["ok"], true, "{:?}", prepared.get("error"));
        (reference, prepared["data"].clone())
    };
    let send = |prepared: &Value| {
        let reply = post(
            "work/commit",
            json!({"commit":prepared["commit"],"budget":budget(),
            "prepared":prepared["prepared"],"authority":prepared["authority"]}),
        );
        assert_eq!(reply["ok"], true, "{reply}");
    };
    let advance = |height| {
        while head(&admission) < height {
            produce_empty_here(&admission).unwrap();
        }
    };
    let recovery = |payload: &Value| {
        post(
            "work/commit-prepare",
            json!({"payload":payload,"recover":true}),
        )
    };

    let (reference, queued) = prepare(81);
    send(&queued);
    let close = queued["register_by"].as_str().unwrap().parse().unwrap();
    advance(close);
    let retired = recovery(&reference);
    assert_eq!(retired["data"]["commit"], queued["commit"]);
    assert_eq!(retired["data"]["filing"]["state"], "retired");
    assert_eq!(retired["data"]["filing"]["retry_remaining"], false);

    let (same, registered) = prepare(82);
    assert_eq!(same, reference);
    assert_ne!(registered["commit"], queued["commit"]);
    send(&registered);
    produce_here(&admission, &[]).unwrap();
    let landing = registered_landing(&admission, registered["commit"]["id"].as_str().unwrap());
    advance(landing);
    assert_eq!(recovery(&reference)["data"]["filing"]["state"], "forfeited");

    let (same, fresh) = prepare(83);
    assert_eq!(same, reference);
    assert_ne!(fresh["commit"], registered["commit"]);

    let queued_id = *blake3::Hash::from_hex(queued["commit"]["id"].as_str().unwrap())
        .unwrap()
        .as_bytes();
    let opening_held = || {
        admission
            .update_journal(|_, journal| {
                use crate::local::journal::{EffectId, GrantId};
                journal
                    .metered()
                    .unwrap()
                    .opening(GrantId([9; 32]), queued_id, EffectId(queued_id))
                    .unwrap()
                    .is_some()
            })
            .unwrap()
    };
    assert!(opening_held());
    let finalized = || {
        admission
            .update(|_, node| {
                node.0
                    .read(nacre_order::node::Select::Head)
                    .unwrap()
                    .finalized()
                    .unwrap()
                    .height
            })
            .unwrap()
    };
    while finalized() < close {
        produce_empty_here(&admission).unwrap();
    }
    assert_eq!(recovery(&reference)["ok"], true);
    assert!(!opening_held());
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

#[test]
fn edit_capacity_returns_the_complete_document_from_one_pin() {
    use crate::local::training_host::edit_capacity::OPERATION;

    let tree = TempTree::new();
    let seed = [73u8; 64];
    let (launcher, network) = founding_launcher(&tree, &seed, &edit_payload());
    super::training::dedicate_capacity_grant(&launcher.data_path().join("training"));
    let export = tree.0.join("export");
    private_dir(&export);
    private::replace(
        launcher.config(),
        "approvals.json",
        json!({"version":1,"data":launcher.data_path(),"export":export})
            .to_string()
            .as_bytes(),
    )
    .unwrap();
    let launcher = Launcher::from_config(launcher.config(), launcher.data_path()).unwrap();
    let mut scope = crate::local::training_host::teacher::OPERATIONS.to_vec();
    scope.sort_unstable();
    private::replace(
        launcher.config(),
        "grants.json",
        json!({"version":1,"grants":[{"client":"cli","principal":PRINCIPAL,
            "network":network,"fork":0,"operations":scope}]})
        .to_string()
        .as_bytes(),
    )
    .unwrap();
    let net = Net::new(network, 0).unwrap();
    let admission = start(&launcher, net);
    let bearer = super::training::attach(&admission, &launcher, network, &scope);
    let _funds = nacre_order::node::fixture_funds(250_000_000);
    produce_here(&admission, &[]).unwrap();
    let automation = HybridSecretKey::from_seeds(&[73; 32], &[73; 32]).unwrap();
    let grant = AuthorityAction::AddSessionKey(Box::new(SessionGrant {
        key: Box::new(automation.public_key().unwrap()),
        co_key: None,
        expiry_height: 10_000,
        max_per_day: List::new(vec![AssetLimit {
            asset: [0; 32],
            limit: 50_000_000,
        }])
        .unwrap(),
        recipients: None,
        actions: AUTOMATION,
        lane: 1,
        calls: SortedSet::new(vec![]).unwrap(),
    }))
    .encode_to_vec();
    produce_here(&admission, &[main_key_tx(&admission, net, 0, &[&grant])]).unwrap();
    let input = super::training::edit_capacity_input(&admission, &launcher);
    let value = dispatch(&admission, &bearer, OPERATION, input.clone());
    assert_eq!(value["ok"], true, "{value}");
    let doc = &value["data"];
    assert_eq!(doc.as_object().unwrap().len(), 9);
    assert_eq!(doc["point"], input["at"]);
    assert_eq!(doc["version"], 1);
    assert_eq!(doc["phase"], "next");
    assert_eq!(doc["limits"].as_object().unwrap().len(), 21);
    assert_eq!(doc["limits"], doc["one_unit_limits"]);
    assert_eq!(doc["prices"].as_object().unwrap().len(), 50);
    assert_eq!(doc["prices"]["policy"], 2);
    assert_eq!(doc["prices"]["start"], "3");
    assert_eq!(doc["prices"]["trial"], "0");
    assert_eq!(doc["prices"]["zero_bond"], true);
    assert_eq!(doc["prices"]["producer_direct"], true);
    assert_eq!(doc["prices"]["device_millis_remaining"], "59000");
    assert_eq!(doc["prices"]["authority_bytes"], "32768");
    assert_eq!(
        doc["prices"]["pledge"],
        SafetyTerms::FOUNDING.author_pledge.to_string()
    );
    let bound = admission
        .update(|_, node| {
            let pin = node.0.read(nacre_order::node::Select::Head).unwrap();
            let release: String = pin
                .release()
                .encode()
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect();
            (
                release,
                hex(pin.header().unwrap().rules),
                pin.next_score_budget().unwrap(),
            )
        })
        .unwrap();
    assert_eq!(doc["release"], bound.0);
    assert_eq!(doc["rules"], bound.1);
    assert_eq!(doc["prices"]["regular_work_remaining"], bound.2.to_string());
    assert_eq!(doc["prices"]["total_work_remaining"], bound.2.to_string());
    assert_eq!(doc["prices"]["forward_limit"], bound.2.to_string());
}
