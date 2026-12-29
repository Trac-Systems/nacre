//! Private block producer for the locks and escrow operations matrix.

use nacre_codec::{BoundedString, Encode, List, SortedSet};
use nacre_ledger::{
    Account, AssetKind, AssetLimit, AuthorityAction, Outcome, SessionGrant, Signer,
};
use serde_json::json;
use tokio::io::AsyncBufReadExt;

use super::*;
use crate::local::{
    fixture_daemon::event,
    human_tx::{
        op39::tests::{Party, empty_block, head, key, land_queued, sign, submit, tx_units},
        op40::tests::{at_json, hex, write_session_file},
    },
    obligations::{Enrollment, Kind},
};

pub(in crate::local) fn serve(root: &Path, principals: [Invoker<'_>; 2], reads: bool) {
    let path = root.join("data");
    let config = Root::test_approved(&root.join("account/.nacre"));
    let launcher = Launcher::from_config(&config, &path).unwrap();
    let genesis = if reads {
        super::grant_fixture::short_definition_with(&path, &[(8, "state_deposit_per_byte", 64)])
            .0
            .genesis
    } else {
        super::grant_fixture::short_definition(&path).0.genesis
    };
    let net = Net::new(genesis.network.id(), 0).unwrap();
    let mut creator = Party::new(key(30));
    let payee = Party::new(key(31));
    let arbiter = Party::new(key(32));
    let outsider = Party::new(key(33));
    let session_seed = 34;
    let grants = principals
        .iter()
        .zip([10u8, 20])
        .map(|(invoker, grant)| {
            let grant = [grant; 32];
            json!({"principal":invoker.principal,"network":net.network_id(),"fork":net.fork_id(),
            "account":creator.account,"key_id":0,"grant":grant,"requests":100,
            "fees":100_000_000u64,"spend":100_000_000u64,"expiry":100})
        })
        .collect::<Vec<_>>();
    let policy = json!({"version":1,"grants":grants}).to_string();
    write_session_file(&launcher, "policy.json", policy.as_bytes(), true);
    write_session_file(
        &launcher,
        &format!("key-{}-0.seed", hex(creator.account)),
        &[[session_seed; 32], [2; 32]].concat(),
        false,
    );
    let data = launcher.root(RootKind::Data).unwrap();
    if reads {
        training(data, principals, net, creator.account);
    }
    let options = Options::from_fields(&object([])).unwrap();
    let (mut node, lock) = open(&launcher, &options, &Headroom(u128::MAX)).unwrap();
    let producer = [0x73; 32];
    empty_block(&mut node, producer);
    node.0
        .fixture_fund_published_accounts(
            [
                creator.account,
                payee.account,
                arbiter.account,
                outsider.account,
            ]
            .map(|id| (id, Account::with_balance(200_000_000))),
        )
        .unwrap();
    let mut recipients = vec![payee.account, arbiter.account];
    if reads {
        recipients.push(creator.account);
    }
    recipients.sort();
    let grant = SessionGrant {
        key: Box::new(key(session_seed).public_key().unwrap()),
        co_key: None,
        expiry_height: 100,
        max_per_day: List::new(vec![AssetLimit {
            asset: [0; 32],
            limit: 50_000_000,
        }])
        .unwrap(),
        recipients: Some(SortedSet::new(recipients).unwrap()),
        actions: (0b11111 << 9)
            | if reads {
                (1 << 16) | (1 << 17) | (1 << 19) | (1 << 20)
            } else {
                0
            },
        lane: 1,
        calls: SortedSet::new(vec![]).unwrap(),
    };
    let signed = {
        let pin = node.0.read(Select::Head).unwrap();
        let action = AuthorityAction::AddSessionKey(Box::new(grant)).encode_to_vec();
        let core = tx_units(
            net,
            creator.participant(),
            Signer::Master,
            None,
            &[action],
            2,
            2_000_000,
        );
        sign(&pin, &core, &creator.secret).unwrap().1
    };
    assert_eq!(
        submit(&mut node, data, &signed, producer).outcome,
        Outcome::Success
    );
    if reads {
        creator.landed();
        holdings(&mut node, &mut creator, data, net, producer);
        let pin = node.0.read(Select::Head).unwrap();
        for (byte, principal) in [
            (70, principals[0]),
            (71, principals[0]),
            (72, principals[1]),
        ] {
            let id = [byte; 32];
            node.5
                .retain_exam(
                    principal.principal,
                    &pin,
                    Enrollment {
                        id,
                        submission: id,
                        kind: Kind::Exam,
                        at: pin.at(),
                    },
                    b"synthetic exam filing",
                    100,
                    false,
                )
                .unwrap();
        }
    }
    let auth = Auth::start_locked(data, config, net, lock).unwrap();
    let mut journal = Journal::open(data).unwrap();
    node.20.provision(&mut journal, net).unwrap();
    node.13.provision(&mut journal, net).unwrap();
    let at = head(&node);
    let admission = Arc::new(Admission::new(auth, journal, node, Hosting::Standalone));
    runtime().unwrap().block_on(async {
        #[cfg(unix)]
        let listeners = Listeners::bind(0, data, &path, &path).await.unwrap();
        #[cfg(windows)]
        let listeners = Listeners::bind(0, data).unwrap();
        event(
            json!({"tcp":listeners.tcp_addr().to_string(),"at":at_json(at),
            "creator":hex(creator.account),"payee":hex(payee.account),
            "arbiter":hex(arbiter.account),"outsider":hex(outsider.account)}),
        );
        let commands = async {
            let mut lines = tokio::io::BufReader::new(tokio::io::stdin()).lines();
            let mut chat = None;
            while let Some(command) = lines.next_line().await.unwrap() {
                if command == "chat-on" && reads {
                    let running = crate::local::openai::start(Some(0), data, &admission)
                        .await
                        .unwrap()
                        .unwrap();
                    event(running.port());
                    chat = Some(running);
                    continue;
                }
                let result = admission
                    .update(|_, node| {
                        if command == "land" {
                            let receipts = land_queued(node, data, producer);
                            assert_eq!(receipts.len(), 1);
                            assert_eq!(receipts[0].outcome, Outcome::Success);
                        } else {
                            assert_eq!(command, "advance");
                            empty_block(node, producer);
                        }
                        at_json(head(node))
                    })
                    .unwrap();
                event(result);
            }
            if let Some(chat) = chat {
                chat.abort();
                chat.finish().await;
            }
        };
        let (stop, shutdown) = tokio::sync::watch::channel(false);
        #[cfg(unix)]
        let limit = listeners.connection_limit(None).unwrap();
        #[cfg(unix)]
        let serve = listeners.serve_host(limit, Arc::clone(&admission), shutdown);
        #[cfg(windows)]
        let serve = listeners.serve_host(Arc::clone(&admission), shutdown);
        let (result, ()) = tokio::join!(serve, async {
            commands.await;
            stop.send(true).unwrap();
        });
        result.unwrap();
    });
}

fn training(data: &Root, principals: [Invoker<'_>; 2], net: Net, account: Hash) {
    let dir = data.create_dir("training").unwrap();
    let grants = principals
        .iter()
        .zip([51u8, 61])
        .map(|(who, id)| {
            json!({"principal":who.principal,"network":net.network_id(),"fork":net.fork_id(),
            "account":account,"work":vec![id;32],"filing":vec![id+1;32],"requests":10,
            "expiry":100,"fees":0,"device_millis":60000})
        })
        .collect::<Vec<_>>();
    let image = b"#!/bin/sh\nexit 0\n";
    let digest = blake3::hash(image);
    let entry = |label, approved: Vec<_>| {
        json!({"label":label,"principals":approved,
        "image":digest.as_bytes(),"bytes":image.len(),"elapsed_ms":5000,"drain_ms":2000,
        "jobs":2,"processes":4,"rss":268435456,"scratch":4096})
    };
    let profiles = [
        entry(
            "reviewed",
            principals.iter().map(|who| who.principal).collect(),
        ),
        entry("operator-only", vec![principals[0].principal]),
    ];
    for (name, value) in [
        (
            "policy.json",
            json!({"version":1,"payout":null,"grants":grants}),
        ),
        ("profiles.json", json!({"version":1,"profiles":profiles})),
    ] {
        private::replace(&dir, name, value.to_string().as_bytes()).unwrap();
    }
    private::replace(&dir, &format!("profile-{}.bin", digest.to_hex()), image).unwrap();
}

fn holdings(node: &mut Node, creator: &mut Party, data: &Root, net: Net, producer: Hash) {
    let mut stake = vec![25];
    false.encode(&mut stake);
    500_000u128.encode(&mut stake);
    24u64.encode(&mut stake);
    let mut name = vec![28];
    BoundedString::<63>::new("fixture-name".into())
        .unwrap()
        .encode(&mut name);
    1u8.encode(&mut name);
    let mut asset = vec![32];
    AssetKind::Fungible {
        decimals: 2,
        cap: Some(5_000),
    }
    .encode(&mut asset);
    Some(creator.account).encode(&mut asset);
    [98u8; 32].encode(&mut asset);
    for action in [stake, name, asset] {
        let wire = {
            let pin = node.0.read(Select::Head).unwrap();
            let core = tx_units(
                net,
                creator.participant(),
                Signer::Master,
                None,
                &[action],
                pin.at().height + 1,
                2_000_000,
            );
            sign(&pin, &core, &creator.secret).unwrap().1
        };
        assert_eq!(
            submit(node, data, &wire, producer).outcome,
            Outcome::Success
        );
        creator.landed();
    }
}
