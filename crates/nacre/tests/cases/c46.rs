use std::{
    path::Path,
    process::Stdio,
    time::{Duration, Instant},
};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use nacre_codec::{Encode, Hash, HashContext, List, SortedSet, h};
use nacre_crypto::{HybridSecretKey, Net, SigningPurpose};
use nacre_exam::View;
use nacre_ledger::{
    AssetLimit, AuthRule, AuthorityAction, Principal, Proof, SessionGrant, SigningContext,
};
use nacre_order::node::{At, Select};
use serde_json::{Value, json};

use super::{
    Binaries, Case, Fixture, Key, Outcome,
    c22::{bind_denied, endpoints, provision},
    c30::check_owners,
    checked_archive,
    clients::{Identity, Transport::Unix},
    error,
    fixture::{atomic_write, copy_node_catalog, hash_text},
    foreground::{Foreground, point, start_finalized},
    matrix::Clients,
    text,
};

#[cfg(windows)]
use super::{c22::publish_first, foreground::start};
#[cfg(unix)]
use super::{
    clients::Endpoints,
    daemon_process::{ChildMode, DaemonProcess},
};

#[path = "../support/c24.rs"]
#[allow(
    dead_code,
    clippy::duplicate_mod,
    reason = "The cases use the short chain definition and mining grant fixture."
)]
mod payments;

const VIEW: &str = "exam/view";
const WINDOW: &str = "upgrade/signal-window";
const TEMPLATES: &str = "work/mining-templates";
const STREAM_OPEN: &str = "wallet/stream-open";
const STREAM_WITHDRAW: &str = "wallet/stream-withdraw";
const SCHEDULE_OPEN: &str = "wallet/schedule-open";
const SCHEDULE_CLAIM: &str = "wallet/schedule-claim";

pub(super) const CASES: &[Case] = &[
    Case {
        name: "exam_view",
        covers: &[Key::Operation(VIEW)],
        run: exam_view,
    },
    Case {
        name: "signal_window",
        covers: &[Key::Operation(WINDOW)],
        run: signal_window,
    },
    Case {
        name: "recurring_payments",
        covers: &[
            Key::Operation(SCHEDULE_CLAIM),
            Key::Operation(SCHEDULE_OPEN),
            Key::Operation(STREAM_OPEN),
            Key::Operation(STREAM_WITHDRAW),
        ],
        run: recurring_payments,
    },
    Case {
        name: "mining_templates",
        covers: &[Key::Operation(TEMPLATES)],
        run: mining_templates,
    },
];

#[test]
#[ignore = "The interface coverage runner executes these cases by default"]
fn round_one_remaining_real_daemon() {
    let target = Path::new(env!("CARGO_TARGET_TMPDIR")).join("interface");
    let binaries = Binaries::build_in(&target);
    let inventory = super::inventory();
    for case in CASES {
        let mut fixture = Fixture::new(&binaries);
        match (case.run)(&mut fixture, &inventory) {
            Outcome::Passed => {}
            Outcome::BindSkipped => println!("Bind unavailable for c46/{}", case.name),
            Outcome::Failed => panic!("c46/{} failed", case.name),
        }
    }
}

fn rejected(
    clients: &mut Clients<'_, '_>,
    operation: &str,
    args: &[&str],
    input: &Value,
    status: u16,
    exit: i32,
    code: &str,
) {
    let reply = clients.http(operation, input, status);
    assert_eq!(reply, error(code), "{operation}");
    // CLI argument validation may use different wording from the daemon.
    assert_eq!(
        clients.cli(operation, args, exit)["error"]["code"],
        code,
        "CLI {operation}"
    );
    assert_eq!(clients.tool(operation, input), reply, "MCP {operation}");
}

fn exam_view(fixture: &mut Fixture<'_>, inventory: &Value) -> Outcome {
    check_owners(inventory, &[VIEW], true);
    let data = fixture.data();
    provision(&data);
    copy_node_catalog(&data);
    let (bundle, table) = payments::short_definition_with(
        &data,
        &[(8, "ExamDeposit", 1), (8, "state_deposit_per_byte", 1)],
    );
    let (head, finalized) = {
        let mut node = checked_archive::open(&data, &bundle, &table);
        // Recreate the empty draw at height six from plan_visibility.
        let (_, payout) = account_rule(&fixture_owner());
        let mut parent = node.read(Select::Head).unwrap().at().block_id;
        for _ in 0..6 {
            parent = node.stage_fixture_payment(parent, payout).unwrap();
        }
        node.follow([]).unwrap();
        let pin = node.read(Select::Head).unwrap();
        (pin.at(), pin.finalized().unwrap().height)
    };
    let scope = &["chain/head", VIEW, "jobs/read"];
    fixture.grants(scope, scope);
    let Some((_daemon, endpoints)) = start_finalized(fixture, head, finalized) else {
        return Outcome::BindSkipped;
    };
    let mut clients = Clients::new(fixture, endpoints, scope);
    let args = ["--source", "head", "--draw-height", "6"];
    let input = json!({"source":{"head":true},"draw_height":"6"});
    let bytes = View::new(bundle.genesis.pool, &[]).unwrap().encode_to_vec();
    let id = hash_text(h(HashContext::ExamView, &bytes));
    let length = bytes.len().to_string();
    let reply = clients.same(VIEW, &args, input.clone());
    assert_eq!(reply["data"], json!({"id":id,"bytes":length,"type":"View"}));
    let retained = clients.same(
        "jobs/read",
        &["--id", &id, "--offset", "0", "--length", &length],
        json!({"id":id,"offset":"0","length":bytes.len()}),
    );
    assert_eq!(
        URL_SAFE_NO_PAD.decode(text(&retained["data"])).unwrap(),
        bytes
    );
    rejected(
        &mut clients,
        VIEW,
        &["--source", "head", "--draw-height", "4"],
        &json!({"source":{"head":true},"draw_height":"4"}),
        404,
        3,
        "not-found",
    );
    clients.refused(&[(VIEW, &args, input)]);
    Outcome::Passed
}

#[cfg(unix)]
fn signal_window(fixture: &mut Fixture<'_>, inventory: &Value) -> Outcome {
    check_owners(inventory, &[WINDOW], true);
    let data = fixture.data();
    provision(&data);
    copy_node_catalog(&data);
    let scope = &["chain/head", WINDOW];
    fixture.grants(scope, scope);

    // Reuse the matrix daemon's signed proposals and simulated voting clock.
    let command = fixture.test_command();
    let mut child = DaemonProcess::launch(
        Path::new(command.get_program()),
        fixture.root(),
        ChildMode::SignalWindow,
    );
    let ready: Value = serde_json::from_str(&child.event()).unwrap();
    let endpoints = Endpoints {
        tcp: text(&ready["tcp"]).parse().unwrap(),
        unix: Endpoints::private_endpoint(&data),
    };
    assert!(endpoints.tcp.ip().is_loopback());
    let mut clients = Clients::new(fixture, endpoints, scope);
    let expired = text(&ready["expired"]);
    let unposted = text(&ready["lock"]);
    let args = ["--id", expired, "--source", "head"];
    let input = json!({"id":expired,"source":{"head":true}});
    let live = clients.same(WINDOW, &args, input.clone());
    assert_eq!(live["data"]["at"], ready["at"]);
    assert_eq!(live["data"]["id"], expired);
    assert_eq!(live["data"]["live"]["status"], "defined");
    assert_eq!(live["data"]["live"]["total"], "0");
    rejected(
        &mut clients,
        WINDOW,
        &["--id", unposted, "--source", "head"],
        &json!({"id":unposted,"source":{"head":true}}),
        404,
        3,
        "not-found",
    );

    let closed: Value = serde_json::from_str(&child.control("timeout")).unwrap();
    let reply = clients.same(WINDOW, &args, input.clone());
    assert_eq!(reply["data"]["at"], closed);
    assert!(reply["data"]["live"].is_null());
    assert_eq!(
        reply["data"]["last_closed"],
        json!({"start":"4033","end":"6049","yes":"0","total":"0",
            "outcome":"timed-out","principal":"burn"})
    );
    assert_eq!(
        reply["data"]["receipt"],
        json!({"height":"6048","outcome":"timed-out","refunded":false})
    );
    clients.refused(&[(WINDOW, &args, input)]);
    clients.mcp.close();
    child.stop();
    Outcome::Passed
}

#[cfg(windows)]
fn signal_window(fixture: &mut Fixture<'_>, inventory: &Value) -> Outcome {
    check_owners(inventory, &[WINDOW], true);
    let data = fixture.data();
    let genesis = provision(&data);
    let head = publish_first(&data, &genesis, nacre_order::node::Check::Sample);
    let scope = &["chain/head", WINDOW];
    fixture.grants(scope, scope);
    let Some((_daemon, endpoints)) = start(fixture, head) else {
        return Outcome::BindSkipped;
    };
    let mut clients = Clients::new(fixture, endpoints, scope);
    // The voting-clock daemon is Unix-only. The checked Windows chain has
    // no posted proposal, so a valid selection returns the absence result.
    let id = hash_text([0; 32]);
    let args = ["--id", &id, "--source", "head"];
    let input = json!({"id":id,"source":{"head":true}});
    rejected(&mut clients, WINDOW, &args, &input, 404, 3, "not-found");
    rejected(
        &mut clients,
        WINDOW,
        &["--id", "invalid", "--source", "head"],
        &json!({"id":"invalid","source":{"head":true}}),
        400,
        1,
        "invalid-argument",
    );
    clients.refused(&[(WINDOW, &args, input)]);
    Outcome::Passed
}

fn fixture_owner() -> HybridSecretKey {
    HybridSecretKey::from_seeds(&[1; 32], &[2; 32]).unwrap()
}

fn account_rule(key: &HybridSecretKey) -> (AuthRule, Hash) {
    let rule = AuthRule::Single(Box::new(key.public_key().unwrap()));
    let account = h(HashContext::Account, &rule.encode_to_vec());
    (rule, account)
}

fn recurrent_open(tag: u8, account: Hash, terms: [u64; 3]) -> Vec<u8> {
    let mut action = vec![tag];
    Principal {
        asset: [0; 32],
        amount: 100,
        to: account,
    }
    .encode(&mut action);
    for term in terms {
        term.encode(&mut action);
    }
    action
}

fn by_id(tag: u8, id: Hash) -> Vec<u8> {
    let mut action = vec![tag];
    id.encode(&mut action);
    action
}

fn add_session(
    at: At,
    account: Hash,
    owner: &HybridSecretKey,
    rule: &AuthRule,
    grant: SessionGrant,
) -> Vec<u8> {
    let mut core = vec![1, 0];
    at.network.encode(&mut core);
    at.fork.encode(&mut core);
    account.encode(&mut core);
    0u16.encode(&mut core);
    0u64.encode(&mut core);
    core.push(0); // Master.
    Some(rule).encode(&mut core);
    1u128.encode(&mut core);
    0u128.encode(&mut core);
    1_000_000u64.encode(&mut core);
    1_000u64.encode(&mut core);
    core.extend([0, 1]); // No sponsor, one action.
    AuthorityAction::AddSessionKey(Box::new(grant)).encode(&mut core);
    core.push(0); // No memo.
    let net = Net::new(at.network, at.fork).unwrap();
    let purpose = SigningPurpose::Tx;
    let context = SigningContext::from_core(net, purpose, purpose.signer_role(), &core).unwrap();
    let mut wire = vec![1, 0];
    wire.extend(core);
    Proof::new(vec![owner.sign(context.message()).unwrap()])
        .unwrap()
        .encode(&mut wire);
    wire.push(0);
    wire
}

fn seed_accrual(fixture: &Fixture<'_>) -> (At, u64, Hash, Hash, Hash) {
    const FUNDING: u64 = 56;
    let data = fixture.data();
    provision(&data);
    let (bundle, table) =
        payments::short_definition_with(&data, &[(8, "state_deposit_per_byte", 64)]);
    let mut node = checked_archive::open(&data, &bundle, &table);
    let at = node.read(Select::Head).unwrap().at();
    let owner = fixture_owner();
    let (rule, account) = account_rule(&owner);
    let mut parent = at.block_id;
    for _ in 0..FUNDING {
        parent = node.stage_fixture_payment(parent, account).unwrap();
    }

    // The accrual matrix funds this owner and approves a separate session key.
    let session_key = HybridSecretKey::from_seeds(&[91; 32], &[2; 32]).unwrap();
    let grant = SessionGrant {
        key: Box::new(session_key.public_key().unwrap()),
        co_key: None,
        expiry_height: 1_000,
        max_per_day: List::new(vec![AssetLimit {
            asset: [0; 32],
            limit: 6_000_000,
        }])
        .unwrap(),
        recipients: Some(SortedSet::new(vec![]).unwrap()),
        actions: (1 << 16) | (1 << 17) | (1 << 19) | (1 << 20),
        lane: 1,
        calls: SortedSet::new(vec![]).unwrap(),
    };
    let wire = add_session(at, account, &owner, &rule, grant);
    node.stage(node.fixture_payment(parent, account, &[wire]).unwrap())
        .unwrap();
    node.follow([]).unwrap();

    node.fixture_post_actions(
        account,
        &owner,
        &[
            recurrent_open(16, account, [FUNDING, FUNDING + 10, FUNDING + 3]),
            recurrent_open(19, account, [FUNDING + 3, 1, 1]),
        ],
    )
    .unwrap();
    let pin = node.read(Select::Head).unwrap();
    assert_eq!(pin.at().height, FUNDING + 2);
    let tx = pin.receipts()[0].tx_id;
    install_session_policy(&data, at, account);
    (
        pin.at(),
        pin.finalized().unwrap().height,
        account,
        nacre_state::object_id(&tx, 0, 0, 6),
        nacre_state::object_id(&tx, 1, 0, 18),
    )
}

fn install_session_policy(data: &Path, at: At, account: Hash) {
    let sessions = data.join("sessions");
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&sessions)
            .unwrap();
    }
    #[cfg(windows)]
    {
        use nacre_host::windows::files::{Directory, Name};
        Directory::open(data)
            .unwrap()
            .create_private_child(&Name::native(sessions.file_name().unwrap()).unwrap())
            .unwrap();
    }
    let grants: Vec<_> = [Identity::Cli, Identity::Mcp]
        .into_iter()
        .zip([1u8, 2])
        .map(|(identity, marker)| {
            let id = [marker; 32];
            json!({"principal":identity.principal(), "network":at.network, "fork":at.fork,
                "account":account, "key_id":0, "grant":id, "requests":100,
                "fees":10_000_000, "spend":10_000_000, "expiry":1000})
        })
        .collect();
    atomic_write(
        &sessions.join("policy.json"),
        json!({"version":1,"grants":grants}).to_string().as_bytes(),
    )
    .unwrap();
    let mut seeds = [2; 64];
    seeds[..32].fill(91);
    atomic_write(
        &sessions.join(format!("key-{}-0.seed", hash_text(account))),
        &seeds,
    )
    .unwrap();
}

fn recurring_payments(fixture: &mut Fixture<'_>, _: &Value) -> Outcome {
    let (head, finalized, account, stream, schedule) = seed_accrual(fixture);
    let scope = &[
        "chain/head",
        SCHEDULE_CLAIM,
        SCHEDULE_OPEN,
        STREAM_OPEN,
        STREAM_WITHDRAW,
    ];
    fixture.grants(scope, scope);
    let Some((_daemon, endpoints)) = start_finalized(fixture, head, finalized) else {
        return Outcome::BindSkipped;
    };
    let mut clients = Clients::new(fixture, endpoints, scope);
    let next = head.height + 1;
    let account_hex = hash_text(account);
    let submit = json!({
        "at":point(head.network,head.height,head.block_id), "sender":account_hex, "lane":1,
        "nonce":"0", "max_base_fee":"1", "tip":"0", "unit_limit":"600000",
        "valid_until":next.to_string(), "sponsor":null, "payer_proof":null, "memo":"",
        "budget":{"account":account_hex,"key_id":0,
            "fee_cap":"10000000","spend_cap":"10000000","expiry":"1000","requests":100}
    });
    let submit_arg = format!("--submit={submit}");
    let mut invalid = submit.clone();
    invalid["lane"] = json!(16);
    let invalid_arg = format!("--submit={invalid}");
    let requests = [
        (
            STREAM_OPEN,
            recurrent_open(16, account, [next, next + 10, next + 3]),
        ),
        (STREAM_WITHDRAW, by_id(17, stream)),
        (SCHEDULE_OPEN, recurrent_open(19, account, [next, 1, 2])),
        (SCHEDULE_CLAIM, by_id(20, schedule)),
    ]
    .map(|(operation, action)| {
        let action = URL_SAFE_NO_PAD.encode(action);
        (operation, format!("--action={action}"), action)
    });
    let mut allowed = Vec::new();
    let mut ids = std::collections::BTreeSet::new();
    for (operation, action_arg, action) in &requests {
        let input = json!({"submit":submit,"action":action});
        rejected(
            &mut clients,
            operation,
            &[&invalid_arg, action_arg],
            &json!({"submit":invalid,"action":action}),
            400,
            1,
            "invalid-argument",
        );
        let args = [submit_arg.as_str(), action_arg.as_str()];
        let reply = clients.same(operation, &args, input.clone());
        let id = text(&reply["data"]["id"]);
        nacre_replay::parse_hash(id).expect("relayed transaction ID");
        assert!(
            ids.insert(id.to_owned()),
            "{operation} reused a transaction ID"
        );
        allowed.push((*operation, args, input));
    }
    let allowed: Vec<_> = allowed
        .iter()
        .map(|(op, args, input)| (*op, args.as_slice(), input.clone()))
        .collect();
    clients.refused(&allowed);
    Outcome::Passed
}

fn mining_templates(fixture: &mut Fixture<'_>, inventory: &Value) -> Outcome {
    check_owners(inventory, &[TEMPLATES], true);
    let data = fixture.data();
    provision(&data);
    copy_node_catalog(&data);
    let (bundle, table) =
        payments::short_definition_with(&data, &[(8, "state_deposit_per_byte", 1)]);
    let open = || checked_archive::open(&data, &bundle, &table);
    let grants = payments::seed_at(&mut open(), 76, 0);
    let payout = hash_text(grants.payout);
    let grant = hash_text(*grants.ids.last().unwrap());
    atomic_write(
        &fixture.config().join("mining.json"),
        json!({"version":1,"payout":payout,"grant":grant,"isolated":true})
            .to_string()
            .as_bytes(),
    )
    .unwrap();
    let scope = &["chain/head", "node/stop", TEMPLATES];
    fixture.grants(scope, scope);

    // As in grant_509, let the shipping miner publish a selected keyless
    // template and stop it before comparing the stable history across clients.
    let mut command = fixture.cli_command();
    command
        .args([
            "--json", "mining", "run", "--payout", &payout, "--grant", &grant, "--data",
        ])
        .arg(&data)
        .stdout(Stdio::piped());
    let mut miner = Foreground::spawn(command);
    let started: Value = serde_json::from_str(&miner.startup_line()).unwrap();
    if bind_denied(&started) {
        return Outcome::BindSkipped;
    }
    assert_eq!(started["ok"], true, "{started}");
    assert_eq!(started["data"]["configured"], grant);
    let endpoints = endpoints(&data);
    let mut attach = fixture.attach_body(Identity::Cli, scope);
    attach["seconds"] = json!(600);
    let handle = endpoints.post(
        Unix,
        "/v1/auth/attach",
        &fixture.bootstrap(),
        &attach.to_string(),
        200,
    );
    let handle = text(&handle["data"]["handle"]);
    let input = json!({"payout":payout});
    let deadline = Instant::now() + super::daemon_process::STARTUP_WAIT - Duration::from_secs(30);
    loop {
        let reply = endpoints.post(
            Unix,
            "/v1/work/mining-templates",
            handle,
            &input.to_string(),
            200,
        );
        if reply["data"]["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["state"] == "selected")
        {
            break;
        }
        assert!(Instant::now() < deadline, "no mined template: {reply}");
        std::thread::sleep(Duration::from_millis(100));
    }
    assert_eq!(
        endpoints.post(Unix, "/v1/node/stop", handle, "{}", 200),
        json!({"ok":true,"data":{"accepted":true}})
    );
    miner.wait();

    let (head, finalized) = {
        let node = open();
        (node.read(Select::Head).unwrap().at(), node.checkpoint().0)
    };
    let Some((_daemon, endpoints)) = start_finalized(fixture, head, finalized) else {
        return Outcome::BindSkipped;
    };
    let mut clients = Clients::new(fixture, endpoints, scope);
    let args = ["--payout", &payout];
    let reply = clients.same(TEMPLATES, &args, input.clone());
    assert_eq!(
        reply["data"]["at"],
        point(head.network, head.height, head.block_id)
    );
    assert_eq!(reply["data"]["payout"], payout);
    let selected = reply["data"]["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["state"] == "selected")
        .expect("selected template");
    assert_eq!(selected["mode"], "rowless");
    assert_eq!(selected["block_pay"], "100000");
    assert_eq!(selected["producer_award"], "100000");
    rejected(
        &mut clients,
        TEMPLATES,
        &["--payout", "invalid"],
        &json!({"payout":"invalid"}),
        400,
        1,
        "invalid-argument",
    );
    clients.refused(&[(TEMPLATES, &args, input)]);
    Outcome::Passed
}
