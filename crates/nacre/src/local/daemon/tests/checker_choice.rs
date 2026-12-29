//! Fixture daemon with a registered provider, a client whose session
//! key may pay two checker accounts, and the host's checker consent behind
//! both listeners. Stdin controls simulate the enabled 09 §5 profile,
//! rewrite the consent, build dispute evidence at the chain's own Release
//! and session-signed checker payments, and report each grant's usage, the
//! session ring, the payment queue and every transport command.

use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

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
        op40::tests::{Agent, at_json, hex},
        pending,
        transaction_fixture::{
            Party, account, empty_block, head, key, sign, submit, transfer, tx_units,
        },
    },
    journal::GrantId,
    serve_reads::tests::tab_open,
    service_fixture::{Service, ServiceTerms, ed_part, provider_fields, stake_action},
};

const NACRE: Hash = [0; 32];
/// The session key's daily NACRE allowance, far above every checker cap.
const RING: u128 = 10_000_000;
/// The provider's signing key K(6) and peer key Ed(K(2)).
const SIGNING: u8 = 6;
const PEER: u8 = 2;
const EXPIRY: u64 = 200;
/// Each principal's checker grant, and a tab grant of the first principal.
const CHECKER_GRANTS: [u8; 2] = [0x60, 0x61];
const TAB_GRANT: u8 = 0x50;

struct Checkers {
    net: Net,
    data: Root,
    service: Root,
    principals: [String; 2],
    provider: Party,
    client: Party,
    tab: Hash,
    agent: Agent,
    /// The consented checker first. The session may pay both.
    checkers: [Hash; 2],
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

/// Transport-addressed object bytes and the Ref a client imports them under.
fn object_json(kind: &str, transport: u8, bytes: &[u8]) -> Json {
    let mut hasher = nacre_p2p::gossip::transport_hasher(transport).unwrap();
    hasher.update(bytes);
    json!({"bytes":URL_SAFE_NO_PAD.encode(bytes),
        "ref":{"type":kind,"id":hex(hasher.finalize()),"bytes":bytes.len().to_string()}})
}

impl Checkers {
    fn ready(node: &mut Node, data: &Root, net: Net, principals: [String; 2]) -> Self {
        let mut provider = Party::new(key(31));
        let mut client = Party::new(key(30));
        let checkers = [Party::new(key(32)).account, Party::new(key(33)).account];
        empty_block(node, [0x73; 32]);
        node.0
            .fixture_fund_published_accounts(
                [provider.account, client.account, checkers[0], checkers[1]]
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
        let opened = post(
            node,
            data,
            net,
            &mut client,
            tab_open(provider.account, 4_000_000, EXPIRY, 13),
        );
        let tab = nacre_state::object_id(&opened, 0, 0, 12);
        // The session may pay either checker: only the host's consent
        // names one of them.
        let mut recipients = checkers.to_vec();
        recipients.sort_unstable();
        let grant = SessionGrant {
            key: Box::new(key(42).public_key().unwrap()),
            co_key: None,
            expiry_height: 10_000,
            max_per_day: List::new(vec![AssetLimit {
                asset: NACRE,
                limit: RING,
            }])
            .unwrap(),
            recipients: Some(SortedSet::new(recipients).unwrap()),
            actions: 0b11,
            lane: 1,
            calls: SortedSet::new(Vec::new()).unwrap(),
        };
        post(
            node,
            data,
            net,
            &mut client,
            AuthorityAction::AddSessionKey(Box::new(grant)).encode_to_vec(),
        );
        let agent = Agent {
            secret: key(42),
            account: client.account,
            key_id: account(node, client.account).session_key_next_id - 1,
            lane: 1,
            nonce: 0,
        };
        let checkers = Self {
            net,
            data: data.clone(),
            service: data.open_dir("service").unwrap(),
            principals,
            provider,
            client,
            tab,
            agent,
            checkers,
            sent: node.16.test_probe(),
        };
        checkers.consent(true, None);
        checkers
    }

    /// Write the host policy: each principal's consent to the first checker
    /// with its disclosure approval and an optional payment approval with
    /// that principal's `(fees, spend)` caps, and a tab grant of the first
    /// principal beside them.
    fn consent(&self, disclose: bool, payment: Option<[(u128, u128); 2]>) {
        let (network, fork) = (self.net.network_id(), self.net.fork_id());
        let payments = payment.map_or([Json::Null, Json::Null], |caps| {
            caps.map(|(fees, spend)| {
                json!({"account":hex(self.client.account),"fees":fees.to_string(),
                    "spend":spend.to_string()})
            })
        });
        let checkers: Vec<_> = self
            .principals
            .iter()
            .zip(CHECKER_GRANTS)
            .zip(payments)
            .map(|((principal, grant), payment)| {
                json!({"principal":principal,"network":network,"fork":fork,
                    "checker":hex(self.checkers[0]),"disclose":disclose,"payment":payment,
                    "grant":hex([grant; 32]),"requests":40,"expiry":EXPIRY})
            })
            .collect();
        let tab = json!({"principal":self.principals[0],"network":network,"fork":fork,
            "account":hex(self.client.account),"tab":hex(self.tab),
            "grant":hex([TAB_GRANT; 32]),"requests":40,"spend":"4000000","expiry":EXPIRY});
        let policy = json!({"version":1,"tabs":[tab],"checkers":checkers});
        private::replace(&self.service, "policy.json", policy.to_string().as_bytes()).unwrap();
    }

    /// Signed evidence for a one-token request at the head's Release.
    fn evidence(&self, node: &Node, variant: &str) -> Json {
        let pin = node.0.read(Select::Head).unwrap();
        let at = pin.at();
        let anchor = if variant == "unanchored" {
            [0x21; 32]
        } else {
            at.block_id
        };
        let output = match variant {
            "oversized" => vec![11; 32_768],
            "out-of-vocabulary" => vec![154_880],
            _ => vec![11],
        };
        let valid_until = if variant == "expired-quote" {
            at.height - 1
        } else {
            at.height
        };
        let signing = if variant == "forged" {
            SIGNING - 1
        } else {
            SIGNING
        };
        let service = Service::with_release(
            pin.release(),
            self.net,
            self.provider.account,
            0,
            anchor,
            self.tab,
            1,
            &output,
            1,
            signing,
            [1, 1],
            None,
            ServiceTerms {
                peer: ed_part(PEER),
                limit: 1,
                valid_until,
            },
        );
        let mut bytes = 1u16.encode_to_vec();
        bytes.extend_from_slice(&service.dispute(0));
        object_json("DisputeEvidence", 64, &bytes)
    }

    fn usage(journal: &Journal, grant: u8) -> Json {
        let used = journal.usage(GrantId([grant; 32])).unwrap();
        json!({"requests":used.requests,"fees":used.amounts.fees.get().to_string(),
            "spend":used.amounts.spend.get().to_string()})
    }

    fn command(&mut self, node: &mut Node, journal: &mut Journal, command: &str) -> Json {
        let number = |text: &str| text.parse::<u128>().unwrap();
        match command
            .split_ascii_whitespace()
            .collect::<Vec<_>>()
            .as_slice()
        {
            ["open-profile"] => node.19.open_profile(),
            ["consent", disclose] => self.consent(*disclose == "1", None),
            ["consent", disclose, fees, spend, other_fees, other_spend] => {
                self.consent(
                    *disclose == "1",
                    Some([
                        (number(fees), number(spend)),
                        (number(other_fees), number(other_spend)),
                    ]),
                );
            }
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
            ["evidence"] => return self.evidence(node, "valid"),
            ["evidence", variant] => return self.evidence(node, variant),
            // A session-signed payment to the consented checker `a`, the
            // other session recipient `b`, or both.
            ["payment", payees, amount] => {
                let amount = number(amount);
                let actions: Vec<_> = payees
                    .chars()
                    .map(|payee| transfer(self.checkers[usize::from(payee == 'b')], NACRE, amount))
                    .collect();
                let signed = self.agent.signed(self.net, &actions, None);
                return object_json("SignedTx", 13, &signed);
            }
            // The same payment signed by the client's Master key.
            ["master-payment", amount] => {
                let pin = node.0.read(Select::Head).unwrap();
                let core = tx_units(
                    self.net,
                    self.client.participant(),
                    Signer::Master,
                    None,
                    &[transfer(self.checkers[0], NACRE, number(amount))],
                    pin.at().height + 10,
                    500_000,
                );
                let signed = sign(&pin, &core, &self.client.secret).unwrap().1;
                return object_json("SignedTx", 13, &signed);
            }
            ["usage", "tab"] => return Self::usage(journal, TAB_GRANT),
            ["usage", principal] => {
                return Self::usage(journal, CHECKER_GRANTS[principal.parse::<usize>().unwrap()]);
            }
            // What the session key spent, the lane nonce and the local
            // payment queue: a payment that was never sent leaves all three.
            ["ring"] => {
                let pin = node.0.read(Select::Head).unwrap();
                let ledger = pin.ledger().ledger();
                let entry = ledger
                    .session(self.agent.account, self.agent.key_id)
                    .unwrap()
                    .unwrap();
                let nonce = ledger.account(self.agent.account).unwrap().unwrap().lanes
                    [usize::from(self.agent.lane)];
                let height = pin.at().height + 1;
                return json!({
                    "spent":(RING - entry.remaining(height, NACRE).unwrap()).to_string(),
                    "nonce":nonce.to_string(),
                    "queued":pending(&self.data, &pin).unwrap().payments.len(),
                });
            }
            ["traffic"] => return json!(self.sent.load(Ordering::SeqCst)),
            _ => panic!("unknown checker fixture command {command}"),
        }
        node.19.provision(journal, self.net).unwrap();
        at_json(head(node))
    }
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
    let mut checkers = Checkers::ready(&mut node, data, net, principals);
    let auth = Auth::start_locked(data, config, net, lock).unwrap();
    let mut journal = Journal::open(data).unwrap();
    node.19.provision(&mut journal, net).unwrap();
    let at = head(&node);
    let admission = Arc::new(Admission::new(auth, journal, node, Hosting::Standalone));
    runtime().unwrap().block_on(async {
        // Evidence and payments reach the node through jobs/import.
        let _imports = Imports::start_worker(&admission).unwrap();
        let listeners = Listeners::bind(0, data, &path, &path).await.unwrap();
        event(
            json!({"tcp":listeners.tcp_addr().to_string(),"at":at_json(at),
            "client":hex(checkers.client.account),"key_id":checkers.agent.key_id,
            "checker":hex(checkers.checkers[0]),"other":hex(checkers.checkers[1])}),
        );
        let commands = async {
            let mut lines = tokio::io::BufReader::new(tokio::io::stdin()).lines();
            while let Some(command) = lines.next_line().await.unwrap() {
                event(
                    admission
                        .update_journal(|node, journal| checkers.command(node, journal, &command))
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
