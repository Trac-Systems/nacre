//! Fixture daemon with a registered provider, a funded tab and the
//! host service policy behind both listeners. Stdin controls simulate the
//! enabled 09 §5 profile, change the host's price consent, build quotes and
//! requests, advance the chain and report the service's store pin and every
//! transport command.

use std::sync::{Arc, atomic::AtomicUsize};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use nacre_codec::{Encode, Hash, HashContext, Hasher, List};
use nacre_ledger::{Account, Outcome, PROVIDER_BOND, Signer};
use serde_json::Value as Json;
use tokio::io::AsyncBufReadExt;

use super::*;
use crate::local::{
    fixture_daemon::event,
    human_tx::{
        op40::tests::{at_json, hex},
        transaction_fixture::{Party, empty_block, head, key, sign, submit, tx_units},
    },
    serve_reads::tests::tab_open,
    service_fixture::{announcement, ed_part, provider_fields, stake_action},
    service_host,
};

/// The tab's deposit, last service height bound and the tab grant's
/// cumulative spend cap, which is below the deposit.
const DEPOSIT: u128 = 5_000_000;
const EXPIRY: u64 = 200;
const SPEND: u128 = 4_000_000;
/// The provider's signing key K(6) and peer key Ed(K(2)).
const SIGNING: u8 = 6;
const PEER: u8 = 2;

struct Market {
    net: Net,
    service: Root,
    principals: [String; 2],
    provider: Party,
    client: Party,
    tab: Hash,
    sent: Arc<AtomicUsize>,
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

fn digest(context: HashContext, bytes: &[u8]) -> Hash {
    let mut hasher = Hasher::new(context);
    hasher.update(bytes);
    hasher.finalize()
}

/// The object bytes and the Ref a client imports them under.
fn object_json(kind: &str, id: Hash, bytes: &[u8]) -> Json {
    json!({"bytes":URL_SAFE_NO_PAD.encode(bytes),
        "ref":{"type":kind,"id":hex(id),"bytes":bytes.len().to_string()}})
}

impl Market {
    fn ready(node: &mut Node, data: &Root, net: Net, principals: [String; 2]) -> Self {
        let mut provider = Party::new(key(31));
        let mut client = Party::new(key(30));
        empty_block(node, [0x73; 32]);
        node.0
            .fixture_fund_published_accounts(
                [provider.account, client.account]
                    .map(|id| (id, Account::with_balance(10 * PROVIDER_BOND))),
            )
            .unwrap();
        let tx = post(
            node,
            data,
            net,
            &mut provider,
            stake_action(PROVIDER_BOND, nacre_ledger::DISPUTE_WINDOW),
        );
        let stake = nacre_state::object_id(&tx, 0, 0, 8);
        post(
            node,
            data,
            net,
            &mut provider,
            provider_fields(51, PEER, SIGNING, stake),
        );
        let tx = post(
            node,
            data,
            net,
            &mut client,
            tab_open(provider.account, DEPOSIT, EXPIRY, 13),
        );
        let market = Self {
            net,
            service: data.open_dir("service").unwrap(),
            principals,
            provider,
            client,
            tab: nacre_state::object_id(&tx, 0, 0, 12),
            sent: node.16.test_probe(),
        };
        market.consent([3, 9]);
        market
    }

    /// Write the host policy: the provider with its consented prices, an
    /// operator grant and a tab grant for each principal.
    fn consent(&self, prices: [u128; 2]) {
        let (network, fork) = (self.net.network_id(), self.net.fork_id());
        let operators = self
            .principals
            .iter()
            .zip([0x40u8, 0x41])
            .map(|(principal, grant)| {
                json!({"principal":principal,"network":network,"fork":fork,
                "grant":hex([grant; 32]),"requests":40,"expiry":EXPIRY})
            });
        let tabs = self
            .principals
            .iter()
            .zip([0x50u8, 0x51])
            .map(|(principal, grant)| {
                json!({"principal":principal,"network":network,"fork":fork,
                "account":hex(self.client.account),"tab":hex(self.tab),"grant":hex([grant; 32]),
                "requests":40,"spend":SPEND.to_string(),"expiry":EXPIRY})
            });
        let policy = json!({"version":1,
            "provider":{"account":hex(self.provider.account),
                "price_in":prices[0].to_string(),"price_out":prices[1].to_string()},
            "operators":operators.collect::<Vec<_>>(),"tabs":tabs.collect::<Vec<_>>()});
        private::replace(&self.service, "policy.json", policy.to_string().as_bytes()).unwrap();
    }

    fn release(node: &Node, height: u64) -> nacre_store::Release {
        let pin = node.0.read(Select::Head).unwrap();
        if height == pin.at().height {
            pin.release()
        } else {
            pin.ancestor_release(height).unwrap()
        }
    }

    fn command(&mut self, node: &mut Node, command: &str) -> Json {
        let number = |text: &str| text.parse::<u128>().unwrap();
        match command
            .split_ascii_whitespace()
            .collect::<Vec<_>>()
            .as_slice()
        {
            ["open-profile"] => node.19.open_profile(),
            ["reopen-service"] => {
                node.19 = ServiceHost::open(&node.2, None).unwrap();
                service_host::resume(node).unwrap();
                assert!(node.19.pinned().is_none());
                node.19.open_profile();
                let _ = service_host::resume(node);
            }
            ["consent", price_in, price_out] => self.consent([number(price_in), number(price_out)]),
            ["advance", height] => {
                let from = head(node);
                let mut parent = from.block_id;
                for _ in from.height..height.parse().unwrap() {
                    parent = node
                        .0
                        .stage_fixture_payment(parent, self.provider.account)
                        .unwrap();
                }
                node.0.follow([]).unwrap();
            }
            ["release", height] => {
                let bytes = Self::release(node, height.parse().unwrap())
                    .encode()
                    .to_vec();
                return object_json("Release", digest(HashContext::Release, &bytes), &bytes);
            }
            // A quote at epoch 0 listing the Release at one height and a
            // request for it at sequence `seq`, anchored at the head.
            [
                "offer",
                price_in,
                price_out,
                max_in,
                max_out,
                prompt,
                max_tokens,
                seq,
                height,
            ] => {
                let release = Self::release(node, height.parse().unwrap());
                let quote = announcement(
                    self.net,
                    self.provider.account,
                    0,
                    ed_part(PEER),
                    &[release],
                    [number(price_in), number(price_out)],
                    EXPIRY,
                    SIGNING,
                );
                let signature = nacre_ledger::AuthorityPolicy::default().caps.sig_bytes;
                let view = nacre_ledger::announcement_view(&quote, signature).unwrap();
                let mut request = 1u16.encode_to_vec();
                self.net.network_id().encode(&mut request);
                self.net.fork_id().encode(&mut request);
                self.tab.encode(&mut request);
                seq.parse::<u64>().unwrap().encode(&mut request);
                self.provider.account.encode(&mut request);
                0u64.encode(&mut request);
                head(node).block_id.encode(&mut request);
                request.extend_from_slice(&release.encode());
                view.id().encode(&mut request);
                List::<u32, { nacre_scorer::T }>::new(vec![7; prompt.parse().unwrap()])
                    .unwrap()
                    .encode(&mut request);
                None::<Hash>.encode(&mut request);
                max_tokens.parse::<u32>().unwrap().encode(&mut request);
                number(max_in).encode(&mut request);
                number(max_out).encode(&mut request);
                let mut hasher = nacre_p2p::gossip::transport_hasher(58).unwrap();
                hasher.update(&quote);
                return json!({
                    "quote": object_json("Announcement", hasher.finalize(), &quote),
                    "request": object_json(
                        "Request",
                        digest(HashContext::InferRequest, &request),
                        &request,
                    ),
                });
            }
            // The Release whose store pin the service holds, if any.
            ["pinned"] => {
                return json!(
                    node.19
                        .pinned()
                        .map(|release| at_json(nacre_order::node::At::from(release)))
                );
            }
            ["traffic"] => {
                return json!(self.sent.load(std::sync::atomic::Ordering::SeqCst));
            }
            // Whether the client tab record holds a pending request.
            ["pending"] => {
                let dir = node.19.tabs_dir().unwrap();
                return json!(crate::local::tabs::load(&dir, self.tab).unwrap().pending());
            }
            _ => panic!("unknown service fixture command {command}"),
        }
        at_json(head(node))
    }
}

#[test]
fn service_request_binds_a_funded_filing_authority() {
    use crate::local::{
        admit::{Check, Identity},
        auth::GrantId,
        head::Intent,
        manifest::schema::Code,
        service_host::{self, Plan, REQUEST},
    };

    let (_tree, launcher) = fixture();
    let path = launcher.data_path();
    copy_node_catalog(path);
    copy_tokenizer(path);
    let net = Net::new(
        super::grant_fixture::short_definition(path)
            .0
            .genesis
            .network
            .id(),
        0,
    )
    .unwrap();
    let data = launcher.root(RootKind::Data).unwrap();
    data.create_dir("service").unwrap();
    let options = Options::from_fields(&object([])).unwrap();
    let (mut node, _lock) = open(&launcher, &options, &Headroom(u128::MAX)).unwrap();
    let mut market = Market::ready(
        &mut node,
        data,
        net,
        ["operator".into(), "assistant".into()],
    );
    let poor = Party::new(key(27)).account;
    node.0
        .fixture_fund_published_accounts([(poor, Account::with_balance(999_999))])
        .unwrap();
    let height = head(&node).height;
    let offer = market.command(
        &mut node,
        &format!("offer 1000000 1000000 1000000 1000000 1 1 1 {height}"),
    );
    let pin = node.0.read(Select::Head).unwrap();
    for (name, kind) in [("request", "Request"), ("quote", "Announcement")] {
        let bytes = URL_SAFE_NO_PAD
            .decode(offer[name]["bytes"].as_str().unwrap())
            .unwrap();
        node.7
            .publisher_mut()
            .scoped("operator", &pin, None)
            .publish(kind, bytes.len() as u64, &mut bytes.as_slice())
            .unwrap();
    }

    let identity = Identity::Scoped {
        invoking: Invoker {
            principal: "operator",
            client: Client::Cli,
        },
        handle: GrantId::from_wire(&"01".repeat(32)),
    };
    let codec = OperationCodec::new(REQUEST).unwrap();
    let resolve = |reporter: Option<Hash>| {
        let mut input = json!({
            "request": offer["request"]["ref"],
            "quote": offer["quote"]["ref"],
            "unprotected": false,
            "budget": {"account":hex(market.client.account), "key_id":0, "fee_cap":"1000000000",
                "spend_cap":"2", "expiry":"200", "requests":1}
        });
        if let Some(reporter) = reporter {
            input["filing_reporter"] = json!(hex(reporter));
        }
        let input = codec.decode_request(input.to_string().as_bytes()).unwrap();
        service_host::authorize(
            &node,
            &Check {
                identity: &identity,
                browser: false,
                operation: REQUEST,
                action_tag: None,
                training_tag: None,
                net,
                input: &input,
                attempt: Attempt::Read,
                budget: None,
                pinned: None,
            },
        )
        .map(|authorized| authorized.intent)
    };
    assert_eq!(resolve(None).err(), Some(Code::HumanActionRequired));
    assert_eq!(resolve(Some(poor)).err(), Some(Code::InsufficientFunds));
    let Intent::Service(plan) = resolve(Some(market.client.account)).unwrap() else {
        panic!("expected a service plan");
    };
    let Plan::Request {
        filing: Some(filing),
        worst: 2,
        protected: true,
        ..
    } = *plan
    else {
        panic!("expected a protected two-unit bill");
    };
    assert_eq!(filing.reporter, market.client.account);
    assert!(filing.verdict_units[1] > filing.verdict_units[0]);
}

pub(in crate::local) fn serve(root: &Path, principals: [Invoker<'_>; 2]) {
    let path = root.join("data");
    let config = Root::test_approved(&root.join("account/.nacre"));
    let launcher = Launcher::from_config(&config, &path).unwrap();
    let genesis = super::grant_fixture::short_definition(&path).0.genesis;
    let net = Net::new(genesis.network.id(), 0).unwrap();
    // The service directory exists before the node opens its host.
    launcher
        .root(RootKind::Data)
        .unwrap()
        .create_dir("service")
        .unwrap();
    let options = Options::from_fields(&object([])).unwrap();
    let (mut node, lock) = open(&launcher, &options, &Headroom(u128::MAX)).unwrap();
    let data = launcher.root(RootKind::Data).unwrap();
    let principals = principals.map(|invoker| invoker.principal.to_owned());
    let mut market = Market::ready(&mut node, data, net, principals);
    let auth = Auth::start_locked(data, config, net, lock).unwrap();
    let mut journal = Journal::open(data).unwrap();
    node.19.provision(&mut journal, net).unwrap();
    let at = head(&node);
    let admission = Arc::new(Admission::new(auth, journal, node, Hosting::Standalone));
    runtime().unwrap().block_on(async {
        // Requests, quotes and Releases reach the node through jobs/import.
        let _imports = Imports::start_worker(&admission).unwrap();
        let listeners = Listeners::bind(0, data, &path, &path).await.unwrap();
        event(
            json!({"tcp":listeners.tcp_addr().to_string(),"at":at_json(at),
            "provider":hex(market.provider.account),"client":hex(market.client.account),
            "tab":hex(market.tab)}),
        );
        let commands = async {
            let mut lines = tokio::io::BufReader::new(tokio::io::stdin()).lines();
            while let Some(command) = lines.next_line().await.unwrap() {
                event(
                    admission
                        .update(|_, node| market.command(node, &command))
                        .unwrap(),
                );
            }
        };
        let limit = listeners.connection_limit(None).unwrap();
        // The host peer path lets the real CLI and MCP select their grants.
        let (stop, shutdown) = tokio::sync::watch::channel(false);
        let serve = listeners.serve_host(limit, Arc::clone(&admission), shutdown);
        let (result, ()) = tokio::join!(serve, async {
            commands.await;
            stop.send(true).unwrap();
        });
        result.unwrap();
    });
}
