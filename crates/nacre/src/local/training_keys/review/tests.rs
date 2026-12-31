//! Exercise the page, the exact reviewed cores and checked receipt installation
//! without a listening socket or a real wallet.
use super::*;
use crate::local::{
    daemon::tests::payment::{Funded, funded},
    human_tx::transaction_fixture::{Bindings, empty_block, land_queued},
    journal::{GrantId, Journal},
    session::{Sessions, training},
};
use nacre_crypto::{HybridSecretKey, SigningMessage, SigningPurpose};
use nacre_ledger::Outcome;
use serde_json::{Value as Json, json};

fn request_body(at: At, author: Hash, items: Json) -> Json {
    json!({"at":{"network":at.network,"fork":at.fork,"height":at.height.to_string(),"block_id":hex(at.block_id)},
        "account":hex(author),"items":items})
}
fn add(kind: &str) -> Json {
    json!({"kind":kind,"label":"Training computer","limit":"8000000","end_ms":(now().unwrap()+WEEK).to_string()})
}
fn draft(node: &Node, browser: Browser, author: Hash, items: Json) -> Draft {
    let pin = node.0.read(Select::Head).unwrap();
    let local = Local {
        principal: "dashboard".into(),
        at: pin.at(),
        branch: pin.snapshot(),
    };
    let raw = request_body(pin.at(), author, items);
    let input = OperationCodec::new(REQUEST)
        .unwrap()
        .decode_request(raw.to_string().as_bytes())
        .unwrap();
    Draft::build(node, &pin, &local, &input, browser).unwrap()
}

#[test]
fn dashboard_only_consent_is_bound_to_body_session_and_one_use() {
    let Funded {
        _tree,
        launcher,
        node,
        lock,
        net,
        sender,
        ..
    } = funded();
    let ops = [MACHINES, REQUEST, JOIN, CANCEL];
    let author = sender.1.account;
    let at = node.checked_head().unwrap();
    let bindings = Bindings::open(launcher, node, lock, net, &ops);
    let browser = bindings.browser(&ops);
    let account = json!({"account":hex(author)});
    assert!(bindings.http_call(MACHINES, &account)["data"].is_null());
    let call = |browser, op, body: &Json, consent: Option<&str>| {
        let reply = bindings.browser_call(browser, op, body, consent);
        let value: Json = serde_json::from_slice(&reply.body).unwrap();
        (value, reply.header.map(|(_, v)| v))
    };
    let (page, _) = call(&browser, MACHINES, &account, None);
    assert_eq!(page["data"]["items"], json!([]), "{page}");
    let body = request_body(at, author, json!([add("local")]));
    for field in ["path", "submit", "password", "account", "recipients"] {
        let mut bad = body.clone();
        bad["items"][0][field] = json!("x");
        assert!(
            OperationCodec::new(REQUEST)
                .unwrap()
                .decode_request(bad.to_string().as_bytes())
                .is_err()
        );
    }
    let (_, consent) = call(&browser, REQUEST, &body, None);
    let mut altered = body.clone();
    altered["items"][0]["limit"] = json!("1");
    assert!(call(&browser, REQUEST, &altered, Some(&consent.unwrap())).0["data"].is_null());
    let (_, consent) = call(&browser, REQUEST, &body, None);
    let consent = consent.unwrap();
    let (reply, _) = call(&browser, REQUEST, &body, Some(&consent));
    let id = reply["data"]["id"].as_str().expect("confirmed proposal");
    assert!(call(&browser, REQUEST, &body, Some(&consent)).0["data"].is_null());
    let cancel = json!({"id":id});
    let other = bindings.browser(&ops);
    let (_, token) = call(&other, CANCEL, &cancel, None);
    assert!(call(&other, CANCEL, &cancel, token.as_deref()).0["data"].is_null());
    let (_, token) = call(&browser, CANCEL, &cancel, None);
    assert_eq!(
        call(&browser, CANCEL, &cancel, token.as_deref()).0["data"]["accepted"],
        true
    );
    bindings.node(|node, data| {
        let dir = pending(data, false).unwrap();
        assert!(read(&dir, &format!("{id}.approved")).unwrap().is_none());
        assert!(
            human_tx::pending(data, &node.0.read(Select::Head).unwrap())
                .unwrap()
                .payments
                .is_empty()
        );
    });
}

fn stage(
    node: &Node,
    launcher: &Launcher,
    draft: &Draft,
    key: Option<&HybridSecretKey>,
) -> Vec<Prepared> {
    let data = &node.2;
    let dir = pending(data, false).unwrap();
    let pin = node.0.read(Select::Head).unwrap();
    let prices = Prices::new(&pin).unwrap();
    let mut items = prepare(data, draft, &prices).unwrap();
    let cli = Subject {
        principal: "operator".into(),
        client: Client::Cli,
        net: draft.origin.net().unwrap(),
    };
    let interaction = Interaction {
        launcher,
        data,
        dir: &dir,
        draft,
        cli,
        original: digest(&encode(draft).unwrap()),
    };
    draft.check(data, &dir).unwrap();
    interaction.stage(&mut items).unwrap();
    if let Some(key) = key {
        let author = draft.origin.author;
        let mut preview = Preview::new(&pin, author, key.public_key().unwrap()).unwrap();
        preview.changes(&pin, &items, &prices).unwrap();
        let summary = preview.describe().unwrap();
        assert!(summary.contains("Sign and queue") && !summary.contains("nonce"));
        let (mut opening, _) = pin.transaction_opening().unwrap();
        human_tx::with_session_queue(data, &pin, author, preview.steps.len(), |publish| {
            for step in &preview.steps {
                let tx = UnsignedTx::read(&step.core, preview.policy).unwrap();
                let body = opening.account(author).unwrap().unwrap();
                assert_eq!(tx.sender().participant.nonce, body.lanes[0]);
                assert_eq!(
                    tx.sender().participant.initial.is_some(),
                    body.auth.is_none()
                );
                let message = SigningMessage::from_core_version(
                    preview.net,
                    SigningPurpose::Tx,
                    preview.policy.transaction_version(),
                    &step.core,
                )
                .unwrap();
                let (raw, after) = preview
                    .verify(step, &opening, key.sign(&message).unwrap())
                    .unwrap();
                opening = after;
                items[step.member].member.tx = Some(step.id());
                publish(step.id(), &raw)?;
            }
            Ok(())
        })
        .unwrap();
        assert!(human_tx::with_session_queue(data, &pin, author, 1, |_| Ok(())).is_err());
    }
    interaction.store(&items).unwrap();
    assert!(interaction.store(&items).is_err());
    items
}
fn record(item: &Prepared) -> &Record {
    let Change::Add { record, .. } = &item.member.change else {
        panic!("expected add");
    };
    record
}
fn lease(node: &Node) -> (Browser, File) {
    let browser = Browser {
        session: random().unwrap(),
        expires: now().unwrap() + WINDOW,
    };
    (browser, browser.hold(&node.2).unwrap())
}

#[test]
fn first_use_mixed_keys_hot_install_reopen_charge_withdraw_and_revoke() {
    let Funded {
        _tree,
        mut node,
        launcher,
        net,
        sender,
        sponsor,
        ..
    } = funded();
    let data = launcher.root(RootKind::Data).unwrap();
    let (browser, held) = lease(&node);
    let author = sender.1.account;
    let mut payments = add("payments");
    payments["recipients"] = json!([hex(sponsor.1.account)]);
    let proposal = draft(&node, browser, author, json!([add("local"), payments]));
    let items = stage(&node, &launcher, &proposal, Some(&sender.0));
    let train = record(&items[0]);
    let pay = record(&items[1]);
    assert_ne!(train.public, pay.public);
    assert!(Record::import(&pay.bytes().unwrap()).is_err());
    assert_eq!(train.recipients.as_deref(), Some(&[][..]));
    assert_eq!(pay.actions, SEND);
    let mut journal = Journal::open(data).unwrap();
    reconcile(&mut node, &mut journal).unwrap();
    assert!(node.20.signer(author, 0).is_err());
    drop(held);
    assert!(
        proposal
            .check(data, &pending(data, false).unwrap())
            .is_err()
    );
    let receipts = land_queued(&mut node, data, author);
    assert_eq!(receipts.len(), 2);
    assert!(receipts.iter().all(|r| r.outcome == Outcome::Success));
    reconcile(&mut node, &mut journal).unwrap();
    let (train_id, pay_id, grant) = {
        let pin = node.0.read(Select::Head).unwrap();
        let (train_id, key) = resolve(pin.ledger().ledger(), author, train.fingerprint()).unwrap();
        let (pay_id, spend) = resolve(pin.ledger().ledger(), author, pay.fingerprint()).unwrap();
        assert_eq!(pay_id, train_id + 1);
        assert_ne!(key.grant.lane, spend.grant.lane);
        assert_eq!(spend.grant, pay.grant(spend.grant.lane).unwrap());
        assert!(install::managed(&node, &pin, "training", author, pay_id, true).is_err());
        assert!(
            install::managed(&node, &pin, "dashboard", author, pay_id, true)
                .unwrap()
                .is_some()
        );
        assert!(training::installed(&node, &pin, net, "other", author, &[48]).is_err());
        assert!(
            training::installed_through(
                &node,
                &pin,
                net,
                "training",
                author,
                &[48],
                (train.expiry, 0)
            )
            .is_err()
        );
        assert!(
            training::installed_through(
                &node,
                &pin,
                net,
                "training",
                author,
                &[48],
                (0, train.limit + 1)
            )
            .is_err()
        );
        assert_eq!(
            training::installed(&node, &pin, net, "training", author, &[48, 49])
                .unwrap()
                .key_id(),
            train_id
        );
        let grant = GrantId(
            install::managed(&node, &pin, "training", author, train_id, false)
                .unwrap()
                .unwrap()
                .grant,
        );
        training::charge(
            &node,
            &pin,
            "training",
            author,
            &mut journal,
            [73; 32],
            Some((1, 2)),
        )
        .unwrap();
        (train_id, pay_id, grant)
    };
    drop(journal);
    let mut journal = Journal::open(data).unwrap();
    node.20 = Sessions::open(data).unwrap();
    node.provision_grants(&mut journal, net).unwrap();
    assert_eq!(journal.usage(grant).unwrap().requests, 1);
    let (browser, _held) = lease(&node);
    let revoke = draft(
        &node,
        browser,
        author,
        json!([{"kind":"revoke","fingerprint":hex(train.fingerprint())}]),
    );
    stage(&node, &launcher, &revoke, Some(&sender.0));
    assert_eq!(
        land_queued(&mut node, data, author)[0].outcome,
        Outcome::Success
    );
    let pin = node.0.read(Select::Head).unwrap();
    assert!(training::installed(&node, &pin, net, "training", author, &[48]).is_err());
    assert!(install::managed(&node, &pin, "training", author, train_id, false).is_err());
    let keys = account_keys(pin.ledger().ledger(), author).unwrap();
    assert_eq!(keys.len(), 1);
    assert_eq!(keys[0].0, pay_id);
    save(
        &pending(data, false).unwrap(),
        &name(proposal.id, "withdrawn"),
        &true,
    )
    .unwrap();
    assert!(install::managed(&node, &pin, "dashboard", author, pay_id, true).is_err());
}

#[test]
fn two_join_files_bind_origins_limits_and_independent_receipts() {
    let Funded {
        _tree,
        mut node,
        launcher,
        sender,
        ..
    } = funded();
    let data = launcher.root(RootKind::Data).unwrap();
    let (browser, _held) = lease(&node);
    let author = sender.1.account;
    let mut imports = vec![];
    let mut fingerprints = BTreeSet::new();
    let mut hosts = [funded(), funded()];
    for host in &hosts {
        let (origin, _hold) = lease(&host.node);
        let proposal = draft(&host.node, origin, author, json!([add("join")]));
        let items = stage(&host.node, &host.launcher, &proposal, None);
        let source = record(&items[0]);
        let mut file = source.bytes().unwrap();
        let imported = Record::import(&file).unwrap();
        assert_eq!(source.comparison().unwrap(), imported.comparison().unwrap());
        assert!(fingerprints.insert(imported.fingerprint()));
        let pin = node.0.read(Select::Head).unwrap();
        let prices = Prices::new(&pin).unwrap();
        assert_eq!(
            imported.check(&pin, author, &prices, imported.deadline),
            Err(Code::Expired)
        );
        let mut foreign = imported.clone();
        foreign.origin.epoch += 1;
        assert_eq!(
            foreign.check(&pin, author, &prices, now().unwrap()),
            Err(Code::WrongBranch)
        );
        foreign = imported.clone();
        foreign.origin.genesis[0] ^= 1;
        assert_eq!(
            foreign.check(&pin, author, &prices, now().unwrap()),
            Err(Code::WrongBranch)
        );
        assert!(file.len() <= 16384);
        imports.push(json!({"kind":"import","file":BASE64.encode(&file)}));
        file[2] ^= 1;
        assert_ne!(
            source.comparison().unwrap(),
            Record::import(&file).unwrap().comparison().unwrap()
        );
        file.push(0);
        assert!(Record::import(&file).is_err());
        assert!(Record::import(&file[..100]).is_err());
    }
    let proposal = draft(&node, browser, author, json!(imports));
    let inspect = |node: &Node| {
        let pin = node.0.read(Select::Head).unwrap();
        proposal.origin.check(&pin, author).unwrap();
        let prices = Prices::new(&pin).unwrap();
        let items = prepare(data, &proposal, &prices).unwrap();
        let mut preview = Preview::new(&pin, author, sender.0.public_key().unwrap()).unwrap();
        preview.changes(&pin, &items, &prices).unwrap();
        (preview.at, preview.steps[0].id(), record(&items[0]).expiry)
    };
    let before = inspect(&node);
    empty_block(&mut node, author);
    let after = inspect(&node);
    assert_ne!(before.0, after.0);
    assert_ne!(before.1, after.1);
    assert_eq!(before.2, after.2);
    let items = stage(&node, &launcher, &proposal, Some(&sender.0));
    assert!(items.iter().all(|item| item.seed.is_none()));
    let queued = human_tx::pending(data, &node.0.read(Select::Head).unwrap())
        .unwrap()
        .payments;
    let receipts = land_queued(&mut node, data, author);
    assert_eq!(receipts.len(), 2);
    assert!(receipts.iter().all(|r| r.outcome == Outcome::Success));
    let pin = node.0.read(Select::Head).unwrap();
    for (host, item) in hosts.iter_mut().zip(&items) {
        let fp = record(item).fingerprint();
        let (id, _) = resolve(pin.ledger().ledger(), author, fp).unwrap();
        assert!(node.20.signer(author, id).is_err());
        empty_block(&mut host.node, author);
        let parent = host.node.checked_head().unwrap().block_id;
        let block = host
            .node
            .0
            .fixture_payment(parent, author, &queued)
            .unwrap();
        host.node.0.stage(block).unwrap();
        host.node.0.follow([]).unwrap();
        let mut journal = Journal::open(&host.node.2).unwrap();
        reconcile(&mut host.node, &mut journal).unwrap();
        let checked = host.node.0.read(Select::Head).unwrap();
        assert_eq!(checked.at(), pin.at());
        let installed = training::installed(
            &host.node,
            &checked,
            host.net,
            "training",
            author,
            &[48, 49],
        )
        .unwrap();
        assert_eq!(installed.key_id(), id);
        for other in &fingerprints {
            if *other != fp {
                let (other_id, _) = resolve(checked.ledger().ledger(), author, *other).unwrap();
                assert!(host.node.20.signer(author, other_id).is_err());
            }
        }
    }
}

#[test]
fn partial_inclusion_activates_only_the_successful_member() {
    let Funded {
        _tree,
        mut node,
        launcher,
        sender,
        net,
        ..
    } = funded();
    let data = launcher.root(RootKind::Data).unwrap();
    let (browser, _lease) = lease(&node);
    let account = sender.1.account;
    let mut payment = add("payments");
    payment["recipients"] = Json::Null;
    let proposal = draft(&node, browser, account, json!([add("local"), payment]));
    let items = stage(&node, &launcher, &proposal, Some(&sender.0));
    let parent = node.checked_head().unwrap().block_id;
    let queued = human_tx::pending(data, &node.0.read(Select::Head).unwrap())
        .unwrap()
        .payments;
    let block = node
        .0
        .fixture_payment(parent, account, &queued[..1])
        .unwrap();
    node.0.stage(block).unwrap();
    node.0.follow([]).unwrap();
    let mut journal = Journal::open(data).unwrap();
    reconcile(&mut node, &mut journal).unwrap();
    let pin = node.0.read(Select::Head).unwrap();
    let (id, _) = resolve(
        pin.ledger().ledger(),
        account,
        record(&items[0]).fingerprint(),
    )
    .unwrap();
    assert_eq!(
        training::installed(&node, &pin, net, "training", account, &[48])
            .unwrap()
            .key_id(),
        id
    );
    let missed = record(&items[1]).fingerprint();
    assert!(resolve(pin.ledger().ledger(), account, missed).is_err());
    assert!(node.20.signer(account, id + 1).is_err());
    assert!(
        install::installed_transaction(&pending(data, false).unwrap(), missed)
            .unwrap()
            .is_none()
    );
    assert!(human_tx::pending(data, &pin).unwrap().payments.is_empty());
}

#[test]
fn renewal_replays_only_the_identical_intent_and_suspends_after_rollback() {
    let Funded {
        _tree,
        mut node,
        launcher,
        net,
        sender,
        sponsor,
        ..
    } = funded();
    let data = launcher.root(RootKind::Data).unwrap();
    let dir = pending(data, true).unwrap();
    let (browser, _lease) = lease(&node);
    let account = sender.1.account;
    let mut journal = Journal::open(data).unwrap();
    let original = draft(&node, browser, account, json!([add("local")]));
    let items = stage(&node, &launcher, &original, Some(&sender.0));
    let old = record(&items[0]);
    assert_eq!(
        land_queued(&mut node, data, account)[0].outcome,
        Outcome::Success
    );
    reconcile(&mut node, &mut journal).unwrap();
    let before = node.checked_head().unwrap();
    let prior = install::training_id(data, account).unwrap().unwrap();
    let mut choice = add("local");
    choice["replace"] = json!(hex(old.fingerprint()));
    let renewal = draft(&node, browser, account, json!([choice]));
    let replacement = stage(&node, &launcher, &renewal, Some(&sender.0));
    let next = record(&replacement[0]);
    assert_ne!(old.fingerprint(), next.fingerprint());
    assert!(next.expiry > old.expiry);
    let receipts = land_queued(&mut node, data, account);
    assert_eq!(receipts.len(), 2);
    assert!(receipts.iter().all(|r| r.outcome == Outcome::Success));
    reconcile(&mut node, &mut journal).unwrap();
    let id = install::training_id(data, account).unwrap().unwrap();
    assert!(id > prior);
    let active = name(next.fingerprint(), "active");
    private::remove(&dir, &active).unwrap();
    {
        let pin = node.0.read(Select::Head).unwrap();
        assert!(training::installed(&node, &pin, net, "training", account, &[48]).is_err());
    }
    node.provision_grants(&mut journal, net).unwrap();
    let grant = {
        let pin = node.0.read(Select::Head).unwrap();
        assert_eq!(
            training::installed(&node, &pin, net, "training", account, &[48])
                .unwrap()
                .key_id(),
            id
        );
        let grant = install::managed(&node, &pin, "training", account, id, false)
            .unwrap()
            .unwrap()
            .grant;
        for _ in 0..2 {
            training::charge(
                &node,
                &pin,
                "training",
                account,
                &mut journal,
                [87; 32],
                Some((2, 3)),
            )
            .unwrap();
        }
        assert_eq!(journal.usage(GrantId(grant)).unwrap().requests, 1);
        grant
    };
    let other = node
        .0
        .stage_fixture_payment(before.block_id, sponsor.1.account)
        .unwrap();
    let tip = node
        .0
        .stage_fixture_payment(other, sponsor.1.account)
        .unwrap();
    node.0.follow([]).unwrap();
    assert_eq!(node.checked_head().unwrap().block_id, tip);
    node.provision_grants(&mut journal, net).unwrap();
    let pin = node.0.read(Select::Head).unwrap();
    assert!(resolve(pin.ledger().ledger(), account, old.fingerprint()).is_ok());
    assert!(training::installed(&node, &pin, net, "training", account, &[48]).is_err());
    assert_eq!(journal.usage(GrantId(grant)).unwrap().requests, 1);
}

#[test]
fn occupied_names_symlinks_and_changed_staged_keys_cannot_activate() {
    let Funded {
        _tree,
        mut node,
        launcher,
        sender,
        ..
    } = funded();
    let data = launcher.root(RootKind::Data).unwrap();
    let (browser, _lease) = lease(&node);
    let author = sender.1.account;
    let proposal = draft(&node, browser, author, json!([add("local")]));
    let items = stage(&node, &launcher, &proposal, Some(&sender.0));
    let key = record(&items[0]);
    let dir = pending(data, false).unwrap();
    let path = launcher.data_path().join("sessions").join("pending");
    let staged = name(key.nonce, "seed");
    let file = path.join(&staged);
    let held = path.join("saved");
    std::fs::rename(&file, &held).unwrap();
    std::os::unix::fs::symlink(&held, &file).unwrap();
    assert!(verify_seed(&dir, key).is_err());
    std::fs::remove_file(&file).unwrap();
    std::fs::hard_link(&held, &file).unwrap();
    assert!(verify_seed(&dir, key).is_err());
    std::fs::remove_file(&file).unwrap();
    private::publish_new_durable(&dir, &staged, &[6; 64]).unwrap();
    assert!(verify_seed(&dir, key).is_err());
    std::fs::rename(&held, &file).unwrap();
    verify_seed(&dir, key).unwrap();
    assert_eq!(
        land_queued(&mut node, data, author)[0].outcome,
        Outcome::Success
    );
    let id = resolve(
        node.0.read(Select::Head).unwrap().ledger().ledger(),
        author,
        key.fingerprint(),
    )
    .unwrap()
    .0;
    let sessions = data.wallet_sessions().unwrap();
    let target = crate::local::session_key::seed_name(author, id);
    private::publish_new_durable(&sessions, &target, &[4; 64]).unwrap();
    let mut journal = Journal::open(data).unwrap();
    assert_eq!(reconcile(&mut node, &mut journal), Err(Code::Busy));
    assert!(
        read(&dir, &name(key.fingerprint(), "active"))
            .unwrap()
            .is_none()
    );
    assert!(read(&sessions, "policy.json").unwrap().is_none());
    assert!(
        private::read(&sessions, &target, 64)
            .unwrap()
            .iter()
            .all(|byte| *byte == 4)
    );
}

#[test]
fn installed_payment_key_requires_the_dashboard_and_its_recipient() {
    use crate::local::human_tx::{op40::tests::at_json, transaction_fixture::transfer};
    let Funded {
        _tree,
        mut node,
        launcher,
        lock,
        net,
        sender,
        sponsor,
    } = funded();
    let data = launcher.root(RootKind::Data).unwrap();
    let (browser, _lease) = lease(&node);
    let account = sender.1.account;
    let payee = sponsor.1.account;
    let mut choice = add("payments");
    choice["recipients"] = json!([hex(payee)]);
    let mut proposal = draft(&node, browser, account, json!([choice]));
    // This fixture's CLI and dashboard deliberately share a principal.
    proposal.owner = "operator".into();
    let Change::Add {
        record: payment, ..
    } = &mut proposal.changes[0]
    else {
        unreachable!()
    };
    payment.service = proposal.owner.clone();
    let items = stage(&node, &launcher, &proposal, Some(&sender.0));
    let key = record(&items[0]);
    assert_eq!(
        land_queued(&mut node, data, account)[0].outcome,
        Outcome::Success
    );
    let mut journal = Journal::open(data).unwrap();
    reconcile(&mut node, &mut journal).unwrap();
    drop(journal);
    let at = node.checked_head().unwrap();
    let (id, entry) = resolve(
        node.0.read(Select::Head).unwrap().ledger().ledger(),
        account,
        key.fingerprint(),
    )
    .unwrap();
    let ops = ["wallet/send", MACHINES, "wallet/session-status"];
    let bindings = Bindings::open(launcher, node, lock, net, &ops);
    let page = bindings.browser(&ops);
    let view = bindings.browser_call(&page, MACHINES, &json!({"account":hex(account)}), None);
    let reply: Json = serde_json::from_slice(&view.body).unwrap();
    assert_eq!(reply["data"]["items"][0]["kind"], "payments", "{reply}");
    assert_eq!(reply["data"]["items"][0]["state"], "active", "{reply}");
    let status = bindings.browser_call(&page, "wallet/session-status", &json!({}), None);
    let reply: Json = serde_json::from_slice(&status.body).unwrap();
    assert_eq!(
        reply["data"]["approved_sessions"][0]["key_id"], id,
        "{reply}"
    );
    let send = |to| {
        json!({
            "submit":{"at":at_json(at),"sender":hex(account),"lane":entry.grant.lane,"nonce":"0",
                "max_base_fee":"1","tip":"0","unit_limit":"600000","valid_until":(at.height+1).to_string(),
                "sponsor":null,"payer_proof":null,"memo":"","budget":{"account":hex(account),"key_id":id,
                    "fee_cap":"1","spend_cap":"100","expiry":(at.height+2).to_string(),"requests":1}},
            "action":BASE64.encode(transfer(to,[0;32],100)),
        })
    };
    let payment = send(payee);
    assert!(bindings.http_call("wallet/send", &payment)["data"].is_null());
    let refused = bindings.browser_call(&page, "wallet/send", &send([19; 32]), None);
    if let Some((_, token)) = refused.header {
        let refused = bindings.browser_call(&page, "wallet/send", &send([19; 32]), Some(&token));
        let reply: Json = serde_json::from_slice(&refused.body).unwrap();
        assert!(reply["data"].is_null());
    }
    let review = bindings.browser_call(&page, "wallet/send", &payment, None);
    let (_, token) = review.header.expect("private payment confirmation");
    let paid = bindings.browser_call(&page, "wallet/send", &payment, Some(&token));
    let reply: Json = serde_json::from_slice(&paid.body).unwrap();
    assert!(reply["data"]["id"].is_string(), "{reply}");
    bindings.node(|node, data| {
        assert_eq!(
            land_queued(node, data, account)[0].outcome,
            Outcome::Success
        );
        let pin = node.0.read(Select::Head).unwrap();
        let (_, active) = resolve(pin.ledger().ledger(), account, key.fingerprint()).unwrap();
        let h = pin.at().height;
        assert_eq!(active.remaining(h + 143, [0; 32]).unwrap(), key.limit - 101);
        assert_eq!(active.remaining(h + 144, [0; 32]).unwrap(), key.limit);
    });
    let view = bindings.browser_call(&page, MACHINES, &json!({"account":hex(account)}), None);
    let reply: Json = serde_json::from_slice(&view.body).unwrap();
    assert_eq!(reply["data"]["items"][0]["used"], "101", "{reply}");
}
