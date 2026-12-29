//! Private chain controls for the scoped tab settlement matrix.

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use nacre_codec::{Encode, Hash, List, SortedSet};
use nacre_ledger::{
    Account, AssetLimit, AuthorityAction, Outcome, PROVIDER_BOND, SessionGrant, Signer,
};
use serde_json::Value as Json;
use tokio::io::AsyncBufReadExt;

use super::*;
use crate::local::{
    fixture_daemon::event,
    human_tx::{
        op40::tests::{at_json, hex, write_session_file},
        transaction_fixture::{
            Party, empty_block, head, key, land_queued, sign, single, submit, tx_units,
        },
    },
    serve_reads::tests::signed_total_on,
    service_fixture::{provider_fields, stake_action},
};

mod checked_quotes;

struct Market {
    net: Net,
    provider: Party,
    client: Party,
    stake: Hash,
}

fn post(node: &mut Node, data: &Root, net: Net, party: &mut Party, action: Vec<u8>) -> Hash {
    let signed = {
        let pin = node.0.read(Select::Head).unwrap();
        let core = tx_units(
            net,
            party.participant(),
            Signer::Master,
            None,
            &[action],
            pin.at().height + 1,
            2_000_000,
        );
        sign(&pin, &core, &party.secret).unwrap().1
    };
    let receipt = submit(node, data, &signed, party.account);
    assert_eq!(receipt.outcome, Outcome::Success);
    party.landed();
    receipt.tx_id
}

fn install(node: &mut Node, data: &Root, market: &mut Market, seed: u8) {
    let grant = SessionGrant {
        key: Box::new(key(seed).public_key().unwrap()),
        co_key: None,
        expiry_height: 10_000,
        max_per_day: List::new(vec![
            AssetLimit {
                asset: [0; 32],
                limit: 50_000_000,
            },
            AssetLimit {
                asset: [0x88; 32],
                limit: 25_000,
            },
        ])
        .unwrap(),
        recipients: Some(SortedSet::new(vec![market.provider.account]).unwrap()),
        actions: (1 << 36) | (1 << 37) | (1 << 39),
        lane: 1,
        calls: SortedSet::new(vec![]).unwrap(),
    };
    post(
        node,
        data,
        market.net,
        &mut market.client,
        AuthorityAction::AddSessionKey(Box::new(grant)).encode_to_vec(),
    );
}

impl Market {
    fn ready(node: &mut Node, data: &Root, net: Net, client: Party) -> Self {
        let provider = Party::new(key(31));
        empty_block(node, [0x73; 32]);
        node.0
            .fixture_fund_published_accounts(
                [provider.account, client.account]
                    .map(|id| (id, Account::with_balance(10 * PROVIDER_BOND))),
            )
            .unwrap();
        let mut market = Self {
            net,
            provider,
            client,
            stake: [0; 32],
        };
        install(node, data, &mut market, 32);
        let tx = post(
            node,
            data,
            net,
            &mut market.provider,
            stake_action(PROVIDER_BOND, nacre_ledger::DISPUTE_WINDOW),
        );
        market.stake = nacre_state::object_id(&tx, 0, 0, 8);
        post(
            node,
            data,
            net,
            &mut market.provider,
            provider_fields(51, 2, 6, market.stake),
        );
        market
    }

    fn command(&mut self, node: &mut Node, data: &Root, command: &str) -> Json {
        match command
            .split_ascii_whitespace()
            .collect::<Vec<_>>()
            .as_slice()
        {
            ["land"] => {
                let receipts = land_queued(node, data, self.provider.account);
                assert_eq!(receipts.len(), 1);
                assert_eq!(receipts[0].outcome, Outcome::Success);
            }
            ["rotate"] => {
                post(
                    node,
                    data,
                    self.net,
                    &mut self.provider,
                    provider_fields(52, 3, 7, self.stake),
                );
                let rotated = key(34);
                post(
                    node,
                    data,
                    self.net,
                    &mut self.client,
                    AuthorityAction::SetAuth(single(&rotated)).encode_to_vec(),
                );
                self.client.secret = rotated;
                install(node, data, self, 35);
            }
            ["advance", height] => {
                let at = head(node);
                stage_empty(node, at, height.parse().unwrap(), self.provider.account);
                node.0.follow([]).unwrap();
            }
            [command @ ("redeem" | "redeem-wire"), tab] => {
                let tab = blake3::Hash::from_hex(tab).unwrap().into();
                let total = signed_total_on(self.net, tab, 3, 2_500_000, 13);
                let action = [&[38][..], &total].concat();
                if *command == "redeem-wire" {
                    return json!(URL_SAFE_NO_PAD.encode(action));
                }
                post(node, data, self.net, &mut self.provider, action);
            }
            fields => return checked_quotes::command(self, node, data, fields),
        }
        at_json(head(node))
    }
}

fn stage_empty(node: &mut Node, from: nacre_order::node::At, through: u64, producer: Hash) {
    let mut parent = from.block_id;
    for _ in from.height..through {
        parent = node.0.stage_fixture_payment(parent, producer).unwrap();
    }
}

pub(in crate::local) fn serve(root: &Path, principals: [Invoker<'_>; 2]) {
    let path = root.join("data");
    let config = Root::test_approved(&root.join("account/.nacre"));
    let launcher = Launcher::from_config(&config, &path).unwrap();
    let genesis = super::grant_fixture::short_definition(&path).0.genesis;
    let net = Net::new(genesis.network.id(), 0).unwrap();
    let client = Party::new(key(30));
    let mut grants = principals
        .iter()
        .zip([10u8, 20])
        .flat_map(|(invoker, grant)| {
            [0u32, 1].map(|key_id| {
            let grant = [grant + key_id as u8; 32];
            json!({"principal":invoker.principal,"network":net.network_id(),"fork":net.fork_id(),
                "account":client.account,"key_id":key_id,"grant":grant,"requests":40,
                "fees":100_000_000u64,"spend":100_000_000u64,"expiry":10_000,
                "assets":[{"asset":([0x88u8; 32]), "limit":12_345}]})
        })
        })
        .collect::<Vec<_>>();
    grants.push(json!({
        "principal":"fixture-unrelated", "network":net.network_id(), "fork":net.fork_id(),
        "account":Party::new(key(31)).account, "key_id":0, "grant":([0x7fu8; 32]),
        "requests":4, "fees":9, "spend":8, "expiry":10_000,
    }));
    let policy = json!({"version":1,"grants":grants}).to_string();
    write_session_file(&launcher, "policy.json", policy.as_bytes(), true);
    for (id, seed) in [32, 35].into_iter().enumerate() {
        let name = format!("key-{}-{id}.seed", hex(client.account));
        write_session_file(&launcher, &name, &[[seed; 32], [2; 32]].concat(), false);
    }
    let options = Options::from_fields(&object([])).unwrap();
    let (mut node, lock) = open(&launcher, &options, &Headroom(u128::MAX)).unwrap();
    let data = launcher.root(RootKind::Data).unwrap();
    let mut market = Market::ready(&mut node, data, net, client);
    let auth = Auth::start_locked(data, config, net, lock).unwrap();
    let mut journal = Journal::open(data).unwrap();
    node.20.provision(&mut journal, net).unwrap();
    let at = head(&node);
    let admission = Arc::new(Admission::new(auth, journal, node, Hosting::Standalone));
    runtime().unwrap().block_on(async {
        let listeners = Listeners::bind(0, data, &path, &path).await.unwrap();
        event(
            json!({"tcp":listeners.tcp_addr().to_string(),"at":at_json(at),
            "client":hex(market.client.account),"provider":hex(market.provider.account)}),
        );
        let commands = async {
            let mut lines = tokio::io::BufReader::new(tokio::io::stdin()).lines();
            while let Some(command) = lines.next_line().await.unwrap() {
                event(
                    admission
                        .update(|_, node| market.command(node, data, &command))
                        .unwrap(),
                );
            }
        };
        let limit = listeners.connection_limit(None).unwrap();
        // Use the host peer path so the real CLI and MCP select their own grants.
        let (stop, shutdown) = tokio::sync::watch::channel(false);
        let serve = listeners.serve_host(limit, Arc::clone(&admission), shutdown);
        let (result, ()) = tokio::join!(serve, async {
            commands.await;
            stop.send(true).unwrap();
        });
        result.unwrap();
    });
}
