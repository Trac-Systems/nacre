//! `uvw_risk`: the risk of a predicted group through both daemon
//! listeners, CLI `--json` and real MCP stdio, for allowed and denied
//! principals.
//!
//! U registers independently for start 1 (landing 18). V and V' register
//! for start 2 and predict the model at 18: V a model that never appears,
//! V' the unchanged model. W registers for start 3 and predicts a landing
//! at 19. Empty blocks carry the model unchanged and nothing lands, so no
//! block is scored. At 18 V' matches, V is a certain mismatch and W still
//! waits. A different empty block 18 is an identical replacement and still
//! matches V'. R is an independent retry for V's author that was signed
//! but never filed: after the mismatch the chain holds no R and the node
//! refuses to file it without the author's own training approval.
//!
//! Every start up to Maturity is work-only on the tiny profile, so these
//! burns are zero. The unit `uvw_risk` checks the paid amounts.

use nacre_codec::{Decode, Encode, Hash, HashContext, Reader, h};
use nacre_crypto::{HybridSecretKey, SigningPurpose};
use nacre_edit::EditPayload;
use nacre_exam::CatalogSource;
use nacre_ledger::{AuthRule, AuthorityContent, Proof, Signer, SigningContext};
use nacre_order::{
    BlockHeader,
    node::{Coordinator, Select},
};
use nacre_replay::Stage;
use nacre_rules::{
    ParameterTable,
    admission::{CommitmentCore, RegistrationParameters, stamp_passes},
    trials::{RevealCore, TrainingContext, hiding_preimage},
};
use serde_json::{Value, json};

use super::{
    Clients, Fixture, binaries, checked_archive, error,
    fixture::{copy_tokenizer, hash_text, write_node_definition},
    foreground::{point, start},
};

const COMMIT: &str = "work/commit";
const PARENT: &str = "work/parent-status";
const RISK: &str = "work/predicted-risk";
const RELEASE: &str = "work/release-status";
/// The CLI and MCP principals' operations, in ascending order.
const SCOPE: &[&str] = &["chain/head", COMMIT, PARENT, RISK, RELEASE];
/// V's predicted model at 18, which never appears.
const MISSED: Hash = [0x5a; 32];
/// W's predicted model at 19, which never appears either.
const LATER: Hash = [0x77; 32];

struct Author {
    key: HybridSecretKey,
    rule: AuthRule,
    account: Hash,
}

impl Author {
    fn new(seed: u8) -> Self {
        let key = HybridSecretKey::from_seeds(&[seed; 32], &[seed + 1; 32]).unwrap();
        let rule = AuthRule::Single(Box::new(key.public_key().unwrap()));
        let account = h(HashContext::Account, &rule.encode_to_vec());
        Self { key, rule, account }
    }
}

/// The fixture's first edit payload. Its declaration stays valid while the
/// model is unchanged.
fn trace_payload() -> Vec<u8> {
    let source = checked_archive::traces().file(Stage::MainOne);
    let opening = source.records().find(|row| row.kind() == "Reveal").unwrap();
    let core = RevealCore::decode(&mut Reader::new(opening.wire())).unwrap();
    source
        .get("EditPayload", &core.payload)
        .unwrap()
        .wire()
        .to_vec()
}

/// A v6 registration for `start` on the archive head, stamped and signed
/// by its author as Master, who pays the fee.
fn sign<S: CatalogSource + Clone>(
    node: &Coordinator<S>,
    start: u64,
    author: &Author,
    expected: Option<Hash>,
    payload: &[u8],
) -> (Vec<u8>, Hash) {
    let pin = node.read(Select::Head).unwrap();
    assert_eq!(pin.at().height + 1, start);
    let wire = pin.training_wire(start).unwrap();
    let net = wire.attempt.net;
    let context = TrainingContext {
        net: (net.network_id(), net.fork_id()),
        anchor: wire.attempt.anchor,
        start,
        trial: wire.attempt.trial,
    };
    let edit = EditPayload::decode(payload, &wire.edit).unwrap();
    let declared = edit.declaration(start - 1, &wire.edit).unwrap();
    let declaration = declared.encode(&wire.edit).unwrap();
    let payload_id = h(HashContext::EditPayload, payload);
    let table = pin.parameters();
    let terms = RegistrationParameters {
        maturity: table.value(7, "Maturity").unwrap() as u64,
        free_trial: table.value(7, "FreeTrial").unwrap() as u64,
        stamp_bits: table.value(6, "StampBits").unwrap() as u32,
        free_bits: table.value(6, "FreeBits").unwrap() as u32,
        ..RegistrationParameters::default()
    };
    let (fee, bits) = terms
        .terms(
            context,
            declared.uses.len() as u128,
            !declared.changes.is_empty(),
        )
        .unwrap();
    assert_eq!(fee, 0, "start {start} is work-only on the tiny profile");
    let salt = blake3::derive_key(
        "nacre uvw_risk fixture salt",
        &[author.account.as_slice(), &start.to_le_bytes()].concat(),
    );
    let genesis = pin.genesis();
    let mut core = CommitmentCore {
        context,
        rules: genesis.rules,
        pool: genesis.pool,
        author: author.account,
        payer: author.account,
        hidden: h(
            HashContext::CommitHide,
            &hiding_preimage(context, author.account, salt, payload_id),
        ),
        bounty: None,
        expected,
        declaration: &declaration,
        fee,
        stamp: 0,
    };
    let mut signed = loop {
        let bytes = core.wire();
        if stamp_passes(&bytes, bits) {
            break bytes;
        }
        core.stamp += 1;
    };
    let initial = pin
        .ledger()
        .ledger()
        .account(author.account)
        .unwrap()
        .and_then(|row| row.auth)
        .is_none();
    let purpose = SigningPurpose::CommitSign;
    let signing = SigningContext::from_core(net, purpose, purpose.signer_role(), &signed).unwrap();
    let authority = AuthorityContent {
        signer: Signer::Master,
        initial: initial.then(|| author.rule.clone()),
        proof: Proof::new(vec![author.key.sign(signing.message()).unwrap()]).unwrap(),
    };
    signed.extend(authority.to_nbe(wire.authority.caps).unwrap());
    false.encode(&mut signed); // No sponsor.
    let id = h(HashContext::Commit, &signed);
    (signed, id)
}

/// Mine and follow one block registering exactly `rows`.
fn register<S: CatalogSource + Clone>(node: &mut Coordinator<S>, producer: Hash, rows: &[&[u8]]) {
    let (snapshot, time) = {
        let pin = node.read(Select::Head).unwrap();
        (pin.snapshot(), pin.next_training_block_time().unwrap())
    };
    let bytes = rows.iter().map(|row| row.len()).sum();
    let (mut block, _, key, enrolled) = node
        .prepare_registration_block_with_budget(
            snapshot,
            producer,
            time,
            rows.iter().copied(),
            rows.len(),
            bytes,
        )
        .unwrap();
    assert_eq!(enrolled.len(), rows.len());
    // The producer's template carries no nonce search.
    let mut header = BlockHeader::decode_exact(&block.header).unwrap();
    loop {
        match header.verify_work(&key) {
            Ok(()) => break,
            Err(nacre_codec::Error::InvalidValue("block puzzle")) => header.nonce += 1,
            Err(error) => panic!("registration work: {error}"),
        }
    }
    block.header = header.encode_to_vec();
    node.stage(block).unwrap();
    node.follow([]).unwrap();
}

/// Stage empty blocks from `parent` and follow the heavier branch.
fn empty<S: CatalogSource + Clone>(
    node: &mut Coordinator<S>,
    mut parent: Hash,
    producer: Hash,
    count: u64,
) -> Hash {
    for _ in 0..count {
        parent = node.stage_fixture_payment(parent, producer).unwrap();
    }
    node.follow([]).unwrap();
    parent
}

fn source(height: u64) -> Value {
    json!({"height":height.to_string()})
}

fn parent(clients: &mut Clients<'_, '_>, commit: &str, height: u64) -> Value {
    let at = height.to_string();
    clients.same(
        PARENT,
        &[commit, "--source", &at],
        json!({"commit":commit,"source":source(height)}),
    )["data"]
        .clone()
}

fn release(clients: &mut Clients<'_, '_>, commit: &str, height: u64) -> Value {
    let at = height.to_string();
    clients.same(
        RELEASE,
        &[commit, "--source", &at],
        json!({"commit":commit,"source":source(height)}),
    )["data"]
        .clone()
}

/// The predicted-risk request at `height` and its CLI arguments.
fn risk_request(
    height: u64,
    attempts: &Value,
    complete: bool,
    proposed: Option<&Value>,
) -> (Value, Vec<String>) {
    let mut input = json!({"source":source(height),"attempts":attempts,"complete":complete});
    let mut args = vec![
        "--source".to_owned(),
        height.to_string(),
        "--attempts".into(),
        attempts.to_string(),
        "--complete".into(),
        complete.to_string(),
    ];
    if let Some(proposed) = proposed {
        input["proposed"] = proposed.clone();
        args.extend(["--proposed".into(), proposed.to_string()]);
    }
    (input, args)
}

fn risk(
    clients: &mut Clients<'_, '_>,
    height: u64,
    attempts: &Value,
    complete: bool,
    proposed: Option<&Value>,
) -> Value {
    let (input, args) = risk_request(height, attempts, complete, proposed);
    let args: Vec<_> = args.iter().map(String::as_str).collect();
    clients.same(RISK, &args, input)["data"].clone()
}

fn link(commit: &str, depends_on: Option<&str>) -> Value {
    json!({"commit":commit,"depends_on":depends_on})
}

/// One attempt's expected link, attempt state and observed parent.
struct Expect<'a> {
    commit: &'a str,
    link: &'a str,
    attempt: &'a str,
    due: Option<u64>,
    observed: Option<&'a Value>,
}

/// Check each attempt's parent status on all clients and return them by
/// signed ID, as the group read orders them.
fn statuses(
    clients: &mut Clients<'_, '_>,
    height: u64,
    unchanged: &str,
    rows: &[Expect<'_>],
) -> Vec<(String, Value)> {
    let mut statuses: Vec<_> = rows
        .iter()
        .map(|row| {
            let status = parent(clients, row.commit, height);
            assert_eq!(status["commit"], row.commit);
            assert_eq!(status["burn"], "0");
            assert_eq!(status["link"], row.link, "{height}: {status}");
            assert_eq!(status["attempt"], row.attempt, "{height}: {status}");
            assert_eq!(status["occupied"], row.attempt == "live");
            assert_eq!(
                status["due"],
                row.due.map_or(Value::Null, |due| json!(due.to_string()))
            );
            assert_eq!(
                status["observed"],
                row.observed.cloned().unwrap_or_default()
            );
            let actual = row.observed.map_or(Value::Null, |_| json!(unchanged));
            assert_eq!(status["actual"], actual, "{height}: {status}");
            (row.commit.to_owned(), status)
        })
        .collect();
    statuses.sort_by(|left, right| left.0.cmp(&right.0));
    statuses
}

/// The group read of a fully linked group: each attempt once with its own
/// status, complete coverage, the live count and zero burns.
fn check_group(report: &Value, statuses: &[(String, Value)], height: u64, live: u64) {
    let attempts = report["attempts"].as_array().unwrap();
    assert_eq!(attempts.len(), statuses.len(), "deduplicated: {report}");
    for (attempt, (commit, status)) in attempts.iter().zip(statuses) {
        assert_eq!(attempt["commit"], *commit);
        assert_eq!(attempt["link_known"], true, "{attempt}");
        assert_eq!(attempt["status"], *status);
    }
    assert_eq!(report["at"]["height"], height.to_string());
    assert_eq!(report["coverage_complete"], true);
    assert_eq!(report["known_live"], live.to_string());
    for burn in ["registered_burn", "possible_burn", "mismatched_burn"] {
        assert_eq!(report[burn], "0", "{burn}");
    }
    assert_eq!(report["later_starts_per_path_bound"], "17");
}

#[test]
fn uvw_risk() {
    let fixture = Fixture::new(binaries());
    let data = fixture.data();
    let genesis = write_node_definition(&data);
    copy_tokenizer(&data);
    let bundle = checked_archive::bundle(&genesis);
    let table = ParameterTable::private_tiny();
    let network = genesis.network.id();
    let payload = trace_payload();
    let [u, v, v_prime, w] = [0x31, 0x41, 0x51, 0x61].map(Author::new);
    let unchanged = hash_text(genesis.zero_model);

    let mut node = checked_archive::open(&data, &bundle, &table);
    let (u_row, u_id) = sign(&node, 1, &u, None, &payload);
    register(&mut node, [0x81; 32], &[&u_row]);
    let (v_row, v_id) = sign(&node, 2, &v, Some(MISSED), &payload);
    let (v_prime_row, v_prime_id) = sign(&node, 2, &v_prime, Some(genesis.zero_model), &payload);
    register(&mut node, [0x81; 32], &[&v_row, &v_prime_row]);
    let (w_row, w_id) = sign(&node, 3, &w, Some(LATER), &payload);
    register(&mut node, [0x81; 32], &[&w_row]);
    // V's author's independent retry for start 4: signed, never filed.
    let (retry_row, retry_id) = sign(&node, 4, &v, None, &payload);
    let third = node.read(Select::Head).unwrap().at().block_id;
    let seventeen = empty(&mut node, third, [0x81; 32], 14);
    let a18 = empty(&mut node, seventeen, [0x82; 32], 1);
    let head = node.read(Select::Head).unwrap().at();
    assert_eq!((head.height, head.block_id), (18, a18));
    drop(node);

    let [u_id, v_id, v_prime_id, w_id, retry_id] =
        [u_id, v_id, v_prime_id, w_id, retry_id].map(hash_text);
    let (u_id, v_id, v_prime_id, w_id, retry_id) = (
        u_id.as_str(),
        v_id.as_str(),
        v_prime_id.as_str(),
        w_id.as_str(),
        retry_id.as_str(),
    );
    let group = json!([
        link(u_id, None),
        link(v_id, Some(u_id)),
        link(v_prime_id, Some(u_id)),
        link(w_id, Some(v_prime_id)),
        link(v_id, Some(u_id)),
    ]);

    fixture.grants(SCOPE, SCOPE);
    let Some((daemon, endpoints)) = start(&fixture, head) else {
        println!("Local listener bind denied for uvw_risk");
        return;
    };
    let mut clients = Clients::new(&fixture, endpoints, SCOPE);

    // Before the due height every predicted attempt waits.
    let waiting = statuses(
        &mut clients,
        17,
        &unchanged,
        &[
            Expect {
                commit: u_id,
                link: "independent",
                attempt: "live",
                due: None,
                observed: None,
            },
            Expect {
                commit: v_id,
                link: "waiting",
                attempt: "live",
                due: Some(18),
                observed: None,
            },
            Expect {
                commit: v_prime_id,
                link: "waiting",
                attempt: "live",
                due: Some(18),
                observed: None,
            },
            Expect {
                commit: w_id,
                link: "waiting",
                attempt: "live",
                due: Some(19),
                observed: None,
            },
        ],
    );
    let proposed = json!({"start":"18","uses":"1","structural":false});
    let report = risk(&mut clients, 17, &group, true, Some(&proposed));
    check_group(&report, &waiting, 17, 4);
    assert_eq!(
        report["proposed"],
        json!({"start":"18","burn_if_registered":"0"})
    );

    // At 18 U did not land. V' matches the unchanged model, V is a certain
    // mismatch and W still waits for 19.
    let a18 = point(network, 18, a18);
    let due = statuses(
        &mut clients,
        18,
        &unchanged,
        &[
            Expect {
                commit: u_id,
                link: "independent",
                attempt: "forfeited",
                due: None,
                observed: None,
            },
            Expect {
                commit: v_id,
                link: "parent-result",
                attempt: "live",
                due: Some(18),
                observed: Some(&a18),
            },
            Expect {
                commit: v_prime_id,
                link: "matched",
                attempt: "live",
                due: Some(18),
                observed: Some(&a18),
            },
            Expect {
                commit: w_id,
                link: "waiting",
                attempt: "live",
                due: Some(19),
                observed: None,
            },
        ],
    );
    let report = risk(&mut clients, 18, &group, true, None);
    check_group(&report, &due, 18, 3);
    assert_eq!(report["proposed"], Value::Null);
    assert_eq!(release(&mut clients, v_id, 18)["phase"], "parent-result");

    // Unknown links: a predicted attempt without a dependency, a dependency
    // that lands at another height and an attempt the chain does not hold.
    let gaps = json!([
        link(u_id, None),
        link(v_id, None),
        link(v_prime_id, Some(u_id)),
        link(w_id, Some(u_id)),
        link(retry_id, None),
    ]);
    let report = risk(&mut clients, 18, &gaps, true, None);
    assert_eq!(report["coverage_complete"], false);
    assert_eq!(report["known_live"], "3");
    let known: Vec<_> = report["attempts"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| {
            (
                row["commit"].as_str().unwrap(),
                row["link_known"].as_bool().unwrap(),
            )
        })
        .collect();
    let mut expected = vec![
        (u_id, true),
        (v_id, false),
        (v_prime_id, true),
        (w_id, false),
        (retry_id, false),
    ];
    expected.sort();
    assert_eq!(known, expected);
    let unknown = &report["attempts"][expected.iter().position(|row| row.0 == retry_id).unwrap()];
    assert_eq!(unknown["status"], Value::Null);
    // The caller's own incomplete record keeps coverage incomplete.
    let report = risk(&mut clients, 18, &group, false, None);
    assert_eq!(report["coverage_complete"], false);
    assert!(
        report["attempts"]
            .as_array()
            .unwrap()
            .iter()
            .all(|row| row["link_known"] == true)
    );
    // One signed ID with two different dependencies is refused.
    let (input, args) = risk_request(
        18,
        &json!([link(v_id, Some(u_id)), link(v_id, None)]),
        true,
        None,
    );
    assert_eq!(clients.http(RISK, &input, 400), error("invalid-argument"));
    assert_eq!(clients.tool(RISK, &input), error("invalid-argument"));
    let args: Vec<_> = args.iter().map(String::as_str).collect();
    assert_eq!(clients.cli(RISK, &args, 3), error("invalid-argument"));
    clients.mcp.close();
    drop(daemon);

    // An identical replacement at 18 becomes the head branch.
    let mut node = checked_archive::open(&data, &bundle, &table);
    let b18 = empty(&mut node, seventeen, [0x83; 32], 1);
    let b19 = empty(&mut node, b18, [0x83; 32], 1);
    let head = node.read(Select::Head).unwrap().at();
    assert_eq!((head.height, head.block_id), (19, b19));
    drop(node);
    let Some((_daemon, endpoints)) = start(&fixture, head) else {
        println!("Local listener bind denied for uvw_risk");
        return;
    };
    let mut clients = Clients::new(&fixture, endpoints, SCOPE);
    let b18 = point(network, 18, b18);
    assert_ne!(a18, b18);
    let replaced = statuses(
        &mut clients,
        18,
        &unchanged,
        &[
            Expect {
                commit: u_id,
                link: "independent",
                attempt: "forfeited",
                due: None,
                observed: None,
            },
            Expect {
                commit: v_id,
                link: "parent-result",
                attempt: "live",
                due: Some(18),
                observed: Some(&b18),
            },
            Expect {
                commit: v_prime_id,
                link: "matched",
                attempt: "live",
                due: Some(18),
                observed: Some(&b18),
            },
            Expect {
                commit: w_id,
                link: "waiting",
                attempt: "live",
                due: Some(19),
                observed: None,
            },
        ],
    );
    check_group(
        &risk(&mut clients, 18, &group, true, None),
        &replaced,
        18,
        3,
    );

    // At 19 V and V' end unlanded and W's prediction is a mismatch, with
    // its own deadline still live.
    let b19 = point(network, 19, b19);
    let landing = statuses(
        &mut clients,
        19,
        &unchanged,
        &[
            Expect {
                commit: u_id,
                link: "independent",
                attempt: "forfeited",
                due: None,
                observed: None,
            },
            Expect {
                commit: v_id,
                link: "parent-result",
                attempt: "forfeited",
                due: Some(18),
                observed: Some(&b18),
            },
            Expect {
                commit: v_prime_id,
                link: "matched",
                attempt: "forfeited",
                due: Some(18),
                observed: Some(&b18),
            },
            Expect {
                commit: w_id,
                link: "parent-result",
                attempt: "live",
                due: Some(19),
                observed: Some(&b19),
            },
        ],
    );
    check_group(&risk(&mut clients, 19, &group, true, None), &landing, 19, 1);
    assert_eq!(release(&mut clients, v_id, 19)["phase"], "forfeited");

    // No independent retry was signed or filed for V's author: the chain
    // holds no R and the node refuses to file R without the author's own
    // training approval.
    let account = hash_text(v.account);
    for height in [18, 19] {
        let input = json!({"commit":retry_id,"source":source(height)});
        assert_eq!(clients.http(PARENT, &input, 404), error("not-found"));
        assert_eq!(clients.tool(PARENT, &input), error("not-found"));
        let at = height.to_string();
        assert_eq!(
            clients.cli(PARENT, &[retry_id, "--source", &at], 3),
            error("not-found")
        );
    }
    let commitment = json!({"type":"Commitment","id":retry_id,"bytes":retry_row.len().to_string()});
    let budget = json!({"account":account,"key_id":0,"requests":1,"expiry":"25",
        "fee_cap":"0","spend_cap":"0"});
    let filing = json!({"commit":commitment,"budget":budget});
    let refused = clients.http(COMMIT, &filing, 403);
    println!("uvw_risk retry filing: {refused}");
    assert_eq!(clients.tool(COMMIT, &filing), refused);
    assert_eq!(
        clients.cli(
            COMMIT,
            &[
                "--commit",
                &commitment.to_string(),
                "--budget",
                &budget.to_string()
            ],
            3
        ),
        refused
    );

    // Denied principals reach no read and no filing.
    let (input, args) = risk_request(19, &group, true, None);
    let args: Vec<_> = args.iter().map(String::as_str).collect();
    let at = "19".to_owned();
    let (commitment, budget) = (commitment.to_string(), budget.to_string());
    clients.refused(&[
        (RISK, &args, input),
        (
            COMMIT,
            &["--commit", &commitment, "--budget", &budget],
            filing,
        ),
        (
            PARENT,
            &[v_id, "--source", &at],
            json!({"commit":v_id,"source":source(19)}),
        ),
        (
            RELEASE,
            &[v_id, "--source", &at],
            json!({"commit":v_id,"source":source(19)}),
        ),
    ]);
    clients.mcp.close();
}
