//! Exam openings through the human CLI with a fresh disclosure at
//! signing and again at submission, then the checked disposition of every
//! seal on the daemon, CLI and MCP.
//!
//! 05 §Eligibility gives the schedule: a seal at 500 opens only at 503 and
//! 504 and settles at 518, and with Maturity 100 an agreement returns at
//! 618. Every archive open replays and work-checks each stored block, so
//! this branch seals at 45 under the short definition's Maturity of 25. The
//! offsets are the same.

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD as WIRE};
use nacre_codec::{BoundedString, Encode};
use nacre_ledger::ExamOpen;
use nacre_order::node::At;
use serde_json::{Value, json};

use super::{
    Clients, binaries,
    checked_payments::short_definition_with,
    clients::{Fixture, Identity, Transport},
    daemon_process::ChildMode,
    error,
    fixture::{atomic_write, copy_node_catalog, copy_tokenizer, write_node_definition},
    foreground::start_finalized,
    op33::{Run, Terminal},
};

/// The seals land here, so the trial starts at the next height.
const SEAL: u64 = 45;
/// Registration closes at SEAL + 2. Openings land only at c+1..s−1.
const FIRST_OPEN: u64 = SEAL + 3;
const LAST_OPEN: u64 = SEAL + 4;
/// b = p + TrialBlocks (18): an unopened seal burns here.
const BURN: u64 = SEAL + 18;
/// b + seal-time Maturity (25): an agreement unlocks here.
const RETURN: u64 = BURN + 25;
/// Block pay to the exam account through this height funds the seals and
/// openings and matures before the burn, so from then on the account's
/// spendable balance moves only with exam dispositions.
const FUNDED: u64 = SEAL - 10;

const READ: &str = "exam/post-status";
const SCOPE: &[&str] = &["chain/head", "exam/open", READ, "wallet/submit"];
const CONFIRM: &str = "Type yes to confirm. ";
const PASSWORD_PROMPT: &str = "Keystore password: ";
const PASSWORD: &str = "disposable exam opening fixture";
const PHRASE: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art";
const SUBMIT: &str = "Submit these exact signed bytes to the local producer";

/// Run the steps in one fixture child, on one open node.
fn steps<const N: usize>(fixture: &Fixture<'_>, steps: [Value; N]) -> [Value; N] {
    let replies = fixture.child_request(ChildMode::ExamOpening, &Value::Array(steps.into()));
    let replies: Vec<Value> = serde_json::from_value(replies).unwrap();
    replies.try_into().unwrap()
}

fn advance(height: u64) -> Value {
    json!({"step":"advance","height":height,"funded":FUNDED})
}

/// Import the opening of a draft's seal, signed when a proof is given.
fn import(draft: &Value, nonce: u64, proof: Option<&str>) -> Value {
    json!({"step":"import","digest":draft["digest"],"nonce":nonce,"proof":proof})
}

fn text(value: &Value) -> &str {
    value.as_str().unwrap()
}

fn height(value: &Value) -> u64 {
    text(&value["at"]["height"]).parse().unwrap()
}

fn amount(value: &Value) -> u128 {
    text(value).parse().unwrap()
}

fn result(run: &Run, exit: i32) -> Value {
    run.envelope(exit, &[PASSWORD.as_bytes(), PHRASE.as_bytes()])
}

fn refuse(run: &Run, code: &str) {
    assert_eq!(result(run, 3)["error"]["code"], code);
}

/// The Tx IDs in the local producer's queue.
fn queued(fixture: &Fixture<'_>) -> Vec<String> {
    match std::fs::read_dir(fixture.data().join("wallet-pending")) {
        Ok(entries) => {
            let mut names: Vec<_> = entries
                .map(|entry| entry.unwrap().file_name().into_string().unwrap())
                .collect();
            names.sort_unstable();
            names
        }
        Err(error) => {
            assert_eq!(error.kind(), std::io::ErrorKind::NotFound);
            Vec::new()
        }
    }
}

/// Nothing reached the local producer's queue after `step` was refused.
fn queue_empty(fixture: &Fixture<'_>, step: &str) {
    assert_eq!(queued(fixture), Vec::<String>::new(), "{step} queued bytes");
}

fn restore(fixture: &Fixture<'_>, account: &str) {
    let mut terminal = Terminal::start(fixture, &["wallet", "restore"]);
    terminal.answer("Recovery phrase: ", PHRASE);
    terminal.answer("Recovery passphrase (empty for none): ", "");
    terminal.answer(CONFIRM, "yes");
    terminal.answer(PASSWORD_PROMPT, PASSWORD);
    terminal.answer("Repeat keystore password: ", PASSWORD);
    assert_eq!(result(&terminal.finish(), 0)["data"]["account"], account);
}

fn unlock(terminal: &mut Terminal) {
    terminal.answer(PASSWORD_PROMPT, PASSWORD);
    terminal.answer(CONFIRM, "yes");
}

/// One private review: the full public disclosure, then the confirmation.
fn review(terminal: &mut Terminal, answer: &str) {
    for label in [
        "Salt ",
        "Source ",
        "Original ",
        "Notices ",
        "Provenance ",
        "Tokens ",
    ] {
        terminal.expect(label);
    }
    terminal.answer(CONFIRM, answer);
}

/// The terminal showed every line of the exact opening being reviewed.
fn disclosed(run: &Run, action: &Value) {
    let bytes = WIRE.decode(text(action)).unwrap();
    let opening = ExamOpen::from_action(&bytes).unwrap();
    assert!(
        opening.disclosure().lines().all(|line| run.showed(line)),
        "the private review must display the exact opening"
    );
}

fn submission(at: &Value, account: &str, nonce: u64) -> Value {
    let head: u64 = text(&at["height"]).parse().unwrap();
    json!({
        "at":at, "sender":account, "lane":0, "nonce":nonce.to_string(),
        "max_base_fee":"1", "tip":"7", "unit_limit":"500000",
        "valid_until":(head + 1).to_string(),
        "sponsor":null, "payer_proof":null, "memo":"",
        "budget":{"account":account,"key_id":0,"fee_cap":"500007","spend_cap":"0",
            "expiry":(head + 2).to_string(),"requests":1}
    })
}

/// The disposition read, identical on both listeners, the CLI and MCP.
fn assert_status(
    clients: &mut Clients<'_, '_>,
    seal: &str,
    state: &str,
    opening: Option<&Value>,
    returned: bool,
) -> Value {
    let reply = clients.same(READ, &["--id", seal], json!({"id":seal}));
    let data = &reply["data"];
    assert_eq!(data["id"], seal);
    assert_eq!(data["state"], state, "{seal}: {reply}");
    assert_eq!(data["seal"]["height"], SEAL.to_string());
    assert_eq!(data["seal_attempts"], "4");
    assert_eq!(data["assigned"], (SEAL + 1).to_string());
    assert_eq!(data["first_open"], FIRST_OPEN.to_string());
    assert_eq!(data["last_open"], LAST_OPEN.to_string());
    assert_eq!(data["opening"], *opening.unwrap_or(&Value::Null));
    assert_eq!(data["forfeit"], BURN.to_string());
    assert_eq!(
        data["return"],
        if returned {
            json!(RETURN.to_string())
        } else {
            Value::Null
        }
    );
    reply
}

/// Start the foreground node at the fixture's head and read through all
/// three clients. MCP runs as the same principal, which owns the records.
fn with_status(fixture: &Fixture<'_>, checked: &Value, check: impl FnOnce(&mut Clients<'_, '_>)) {
    let at = &checked["at"];
    let point = At {
        network: at["network"].as_u64().unwrap() as u32,
        fork: at["fork"].as_u64().unwrap() as u32,
        height: height(checked),
        block_id: *blake3::Hash::from_hex(text(&at["block_id"]))
            .unwrap()
            .as_bytes(),
    };
    let principal = Identity::Cli.principal();
    let policy = ["cli", "mcp"].map(|client| {
        json!({"principal":principal,"client":client,"network":point.network,
            "fork":point.fork,"operations":SCOPE})
    });
    atomic_write(
        &fixture.config().join("grants.json"),
        &serde_json::to_vec(&json!({"version":1,"grants":policy})).unwrap(),
    )
    .unwrap();
    let (node, endpoints) = start_finalized(fixture, point, checked["finalized"].as_u64().unwrap())
        .expect("the loopback listeners are required for parity");
    let mut clients = Clients::new(fixture, endpoints, SCOPE);
    check(&mut clients);
    clients.mcp.close();
    drop(node);
}

/// Both listeners refuse the allowed and the denied handle alike, and so
/// does the stdio tool: only the private CLI can disclose.
fn guard(clients: &mut Clients<'_, '_>, operation: &str, body: &Value) {
    let request = body.to_string();
    let path = format!("/v1/{operation}");
    let expected = json!({"ok":false,"error":{"code":"human-action-required",
        "message":"Human action is required.","hint":"Use the trusted local CLI.","deadline":null}});
    for transport in [Transport::Unix, Transport::Tcp] {
        for handle in [&clients.allowed, &clients.denied] {
            assert_eq!(
                clients
                    .endpoints
                    .post(transport, &path, handle, &request, 403),
                expected
            );
        }
    }
    assert_eq!(clients.tool_without_approval(operation, body), expected);
}

#[test]
fn private_main_key_command_queues_the_reviewed_action_once() {
    let fixture = Fixture::new(binaries());
    let data = fixture.data();
    write_node_definition(&data);
    copy_node_catalog(&data);
    copy_tokenizer(&data);
    short_definition_with(&data, &[]);
    // Mature enough block pay to cover the name rent, fee reserve and deposit.
    let [prepared, checked] = steps(&fixture, [json!({"step":"prepare"}), advance(FUNDED + 10)]);
    let account = text(&prepared["account"]);
    restore(&fixture, account);

    let label = "private-command";
    let mut action = vec![28];
    BoundedString::<63>::new(label.into())
        .unwrap()
        .encode(&mut action);
    1u8.encode(&mut action);
    let action = WIRE.encode(action);
    let mut terms = submission(&checked["at"], account, 0);
    fn command<'a>(submit: &'a str, action: &'a str) -> [&'a str; 6] {
        [
            "wallet",
            "name-register",
            "--submit",
            submit,
            "--action",
            action,
        ]
    }

    let mut too_small = Terminal::start(&fixture, &command(&terms.to_string(), &action));
    unlock(&mut too_small);
    refuse(&too_small.finish(), "limit-exceeded");
    queue_empty(&fixture, "budget refusal");

    terms["budget"]["spend_cap"] = json!("100000000");
    let terms = terms.to_string();
    let run = |answer| {
        let mut terminal = Terminal::start(&fixture, &command(&terms, &action));
        unlock(&mut terminal);
        terminal.expect("Register name private-command for 1 year");
        terminal.expect("Approve signing and queueing this transaction for the local producer.");
        terminal.answer(CONFIRM, answer);
        terminal.finish()
    };
    refuse(&run("no"), "cancelled");
    queue_empty(&fixture, "declined name registration");
    let reply = result(&run("yes"), 0);
    let id = text(&reply["data"]["id"]);
    let path = data.join("wallet-pending").join(id);
    let signed = std::fs::read(&path).unwrap();
    assert_eq!(queued(&fixture), [id]);
    assert_eq!(result(&run("yes"), 0), reply);
    assert_eq!(std::fs::read(path).unwrap(), signed);
    assert_eq!(
        steps(&fixture, [json!({"step":"land-wallet-payment"})]),
        [reply["data"].clone()]
    );
    queue_empty(&fixture, "landed name registration");
}

#[test]
fn exam_post_releases_the_signed_opening_only_inside_the_window() {
    let fixture = Fixture::new(binaries());
    let data = fixture.data();
    write_node_definition(&data);
    copy_node_catalog(&data);
    copy_tokenizer(&data);
    short_definition_with(&data, &[(8, "ExamDeposit", 1000)]);
    let [prepared, checked] = steps(&fixture, [json!({"step":"prepare"}), advance(SEAL - 1)]);
    let account = text(&prepared["account"]);
    restore(&fixture, account);
    let candidate = text(&prepared["candidates"][0]);
    let draft = fixture.cli_json(&["exam", "prepare", "--candidate", candidate], 0);
    let mut terms = submission(&checked["at"], account, 0);
    terms["budget"]["fee_cap"] = json!("1000014");
    terms["budget"]["spend_cap"] = draft["data"]["deposit"].clone();
    terms["budget"]["expiry"] = json!((LAST_OPEN + 1).to_string());
    terms["budget"]["requests"] = json!(2);
    let terms = terms.to_string();
    let action = text(&draft["data"]["action"]);
    let mut post = Terminal::start(
        &fixture,
        &[
            "exam",
            "post",
            "--submit",
            &terms,
            "--action",
            action,
            "--disclose",
        ],
    );
    unlock(&mut post);
    post.expect("Exam seal");
    post.expect("Original ");
    post.expect("Approve signing and automatically publishing the exact opening");
    post.answer(CONFIRM, "yes");
    let posted = result(&post.finish(), 0);
    let [landed, early] = steps(
        &fixture,
        [
            json!({"step":"land-exam-seal"}),
            json!({"step":"scheduled-exam"}),
        ],
    );
    assert_eq!(posted["data"], landed);
    assert_eq!(early, 0);

    let [_, first, _, last] = steps(
        &fixture,
        [
            advance(FIRST_OPEN - 1),
            json!({"step":"scheduled-exam"}),
            advance(LAST_OPEN - 1),
            json!({"step":"scheduled-exam","land":true}),
        ],
    );
    assert_eq!(first, 1);
    assert_eq!(last, 1);
    let [late] = steps(&fixture, [json!({"step":"scheduled-exam"})]);
    assert_eq!(late, 0);
}

#[test]
fn open_503() {
    let fixture = Fixture::new(binaries());
    let data = fixture.data();
    write_node_definition(&data);
    copy_node_catalog(&data);
    copy_tokenizer(&data);
    // Small deposits keep the funding stretch short; the parent rate 1
    // prices first-use storage at 1 per byte.
    short_definition_with(&data, &[(8, "ExamDeposit", 1000)]);
    let [prepared] = steps(&fixture, [json!({"step":"prepare"})]);
    let account = text(&prepared["account"]);
    fixture.grants(SCOPE, SCOPE);
    restore(&fixture, account);
    let drafts: Vec<_> = prepared["candidates"]
        .as_array()
        .unwrap()
        .iter()
        .map(|id| {
            fixture.cli_json(&["exam", "prepare", "--candidate", text(id)], 0)["data"].clone()
        })
        .collect();

    // Before c: the review refuses before it shows any opening material.
    let [_, posted, _, early] = steps(
        &fixture,
        [
            advance(SEAL - 1),
            json!({"step":"seal","actions":[drafts[0]["action"], drafts[1]["action"]]}),
            advance(SEAL + 1),
            import(&drafts[0], 4, None),
        ],
    );
    assert_eq!(height(&posted), SEAL);
    let [first, second, reverted, mismatch] = std::array::from_fn(|i| text(&posted["seals"][i]));
    let early_ref = early["reference"].to_string();
    let mut early = Terminal::start(
        &fixture,
        &["wallet", "sign", "--tx", &early_ref, "--disclose"],
    );
    let early = early.finish();
    refuse(&early, "stale-reference");
    assert!(!early.showed("Salt "));

    // At c the opening for c+1 is signed only with --disclose, after the
    // full public disclosure.
    let [close, unsigned] = steps(&fixture, [advance(SEAL + 2), import(&drafts[0], 4, None)]);
    let tx = unsigned["reference"].to_string();
    let mut sign = Terminal::start(&fixture, &["wallet", "sign", "--tx", &tx]);
    refuse(&sign.finish(), "human-action-required");
    let mut sign = Terminal::start(&fixture, &["wallet", "sign", "--tx", &tx, "--disclose"]);
    unlock(&mut sign);
    review(&mut sign, "yes");
    let sign = sign.finish();
    disclosed(&sign, &unsigned["action"]);
    let proof = result(&sign, 0);
    let [signed] = steps(
        &fixture,
        [import(&drafts[0], 4, Some(text(&proof["data"])))],
    );
    assert_eq!(signed["id"], unsigned["id"]);
    let reference = signed["reference"].to_string();

    with_status(&fixture, &close, |clients| {
        let report = assert_status(clients, first, "assigned", None, true);
        assert_eq!(report["data"]["deposit"], drafts[0]["deposit"]);
        guard(
            clients,
            "wallet/submit",
            &json!({"signed":signed["reference"],"disclose":true}),
        );
        guard(
            clients,
            "exam/open",
            &json!({"submit":submission(&close["at"], account, 4),
            "action":unsigned["action"],"disclose":true}),
        );
        clients.refused(&[(READ, &["--id", first], json!({"id":first}))]);
        assert_eq!(
            clients.tool(READ, &json!({"id":first})),
            error("permission-denied")
        );
        assert_eq!(
            clients.tool(
                "wallet/submit",
                &json!({"signed":signed["reference"],"disclose":true})
            )["error"]["code"],
            "human-action-required"
        );
    });

    // Submission discloses again. A refusal, a decline or a draft changed
    // during the review queues nothing.
    let mut submit = Terminal::start(&fixture, &["wallet", "submit", "--signed", &reference]);
    refuse(&submit.finish(), "human-action-required");
    queue_empty(&fixture, "a submission without --disclose");
    let args = ["wallet", "submit", "--signed", &reference, "--disclose"];
    let mut submit = Terminal::start(&fixture, &args);
    review(&mut submit, "no");
    let declined = submit.finish();
    disclosed(&declined, &unsigned["action"]);
    refuse(&declined, "cancelled");
    queue_empty(&fixture, "a declined submission");

    let draft = data.join("exam-drafts").join(text(&drafts[0]["digest"]));
    let original = std::fs::read(&draft).unwrap();
    let mut changed = original.clone();
    changed[32] ^= 1;
    let mut submit = Terminal::start(&fixture, &args);
    submit.expect("Tokens ");
    atomic_write(&draft, &changed).unwrap();
    submit.answer(CONFIRM, "yes");
    refuse(&submit.finish(), "stale-reference");
    atomic_write(&draft, &original).unwrap();
    queue_empty(&fixture, "a submission of a changed draft");

    let mut submit = Terminal::start(&fixture, &args);
    review(&mut submit, "yes");
    assert_eq!(result(&submit.finish(), 0)["data"]["id"], signed["id"]);

    // First opening height: the queued opening agrees, a duplicate of its
    // content reverts and leaves its seal pending, and a wrong salt burns
    // at once. Each verdict is the receipt's own event. Only agreement adds
    // the locked return event, unlocking at b + Maturity.
    let [opened, at_last] = steps(
        &fixture,
        [
            json!({"step":"open","failures":posted["failures"]}),
            import(&drafts[1], 7, None),
        ],
    );
    assert_eq!(height(&opened), FIRST_OPEN);
    assert_eq!(
        opened["outcomes"],
        json!(["agreement", "Reverted(0)", "mismatch"])
    );
    assert_eq!(
        opened["returns"],
        json!([{"id":first,"account":account,"amount":drafts[0]["deposit"],
            "unlock":RETURN.to_string()}])
    );

    // The combined command signs and submits, disclosing before each. A
    // decline at submission queues nothing.
    let fields = submission(&opened["at"], account, 7).to_string();
    let args = [
        "exam",
        "open-seal",
        "--seal",
        second,
        "--submit",
        &fields,
        "--disclose",
    ];
    let mut open = Terminal::start(&fixture, &args);
    unlock(&mut open);
    review(&mut open, "yes");
    open.expect(SUBMIT);
    review(&mut open, "no");
    let declined = open.finish();
    disclosed(&declined, &at_last["action"]);
    refuse(&declined, "cancelled");
    // Only the first opening, already included, waits for the producer to
    // prune it on its next read.
    assert_eq!(
        queued(&fixture),
        [text(&signed["id"])],
        "a declined combined opening queued bytes"
    );
    let mut open = Terminal::start(&fixture, &args);
    unlock(&mut open);
    review(&mut open, "yes");
    open.expect(SUBMIT);
    review(&mut open, "yes");
    assert_eq!(result(&open.finish(), 0)["data"]["id"], at_last["id"]);

    let [last] = steps(&fixture, [json!({"step":"open"})]);
    assert_eq!(height(&last), LAST_OPEN);
    assert_eq!(last["outcomes"], json!(["agreement"]));
    assert_eq!(
        last["returns"],
        json!([{"id":second,"account":account,"amount":drafts[1]["deposit"],
            "unlock":RETURN.to_string()}])
    );
    with_status(&fixture, &last, |clients| {
        assert_status(
            clients,
            first,
            "return-scheduled",
            Some(&opened["at"]),
            true,
        );
        assert_status(clients, second, "return-scheduled", Some(&last["at"]), true);
        assert_status(
            clients,
            reverted,
            "opening-reverted",
            Some(&opened["at"]),
            true,
        );
        assert_status(
            clients,
            mismatch,
            "mismatch-burn",
            Some(&opened["at"]),
            false,
        );
    });

    // After s−1 the opening is refused before any disclosure.
    let fields = submission(&last["at"], account, 8).to_string();
    let mut late = Terminal::start(
        &fixture,
        &[
            "exam",
            "open",
            "--action",
            text(&posted["failures"][0]),
            "--submit",
            &fields,
            "--disclose",
        ],
    );
    unlock(&mut late);
    let late = late.finish();
    refuse(&late, "stale-reference");
    assert!(!late.showed("Salt "));

    // The reverted seal stays escrowed through b − 1 and burns at b. The
    // burn takes nothing from the spendable balance.
    let [pending, burned] = steps(&fixture, [advance(BURN - 1), advance(BURN)]);
    assert_eq!(pending["escrowed"], json!([reverted]));
    assert_eq!(burned["escrowed"], json!([]));
    assert_eq!(burned["previous_spendable"], burned["spendable"]);
    with_status(&fixture, &burned, |clients| {
        assert_status(clients, reverted, "forfeited", Some(&opened["at"]), false);
        assert_status(
            clients,
            first,
            "return-scheduled",
            Some(&opened["at"]),
            true,
        );
        assert_status(clients, second, "return-scheduled", Some(&last["at"]), true);
    });

    // Both agreements unlock together at b + Maturity.
    let [returned] = steps(&fixture, [advance(RETURN)]);
    assert_eq!(returned["previous_spendable"], burned["spendable"]);
    assert_eq!(
        amount(&returned["spendable"]) - amount(&returned["previous_spendable"]),
        amount(&drafts[0]["deposit"]) + amount(&drafts[1]["deposit"]),
    );
    with_status(&fixture, &returned, |clients| {
        assert_status(clients, first, "returned", Some(&opened["at"]), true);
        assert_status(clients, second, "returned", Some(&last["at"]), true);
        assert_status(clients, reverted, "forfeited", Some(&opened["at"]), false);
        assert_status(
            clients,
            mismatch,
            "mismatch-burn",
            Some(&opened["at"]),
            false,
        );
    });
}
