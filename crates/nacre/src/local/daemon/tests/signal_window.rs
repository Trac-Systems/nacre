//! Private chain controls for the upgrade voting matrix.

use super::*;
use crate::local::{
    fixture_daemon::event,
    human_tx::op40::tests::{at_json, hex},
};
use nacre_codec::{Encode, HashContext, h};
use nacre_crypto::HybridSecretKey;
use nacre_ledger::{Account, AuthRule};
use nacre_rules::{GenesisBundle, GenesisDocuments, Proposal};
use tokio::io::AsyncBufReadExt;

const PAYOUT: Hash = [72; 32];

pub(super) fn stage_dependencies(node: &Node, path: &Path, bundle: &GenesisBundle) {
    let rules = &bundle.rules;
    let documents = GenesisDocuments::pinned().unwrap();
    let spec = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../spec");
    for (entry, name) in documents
        .formats()
        .catalog()
        .iter()
        .zip(nacre_rules::DEFINITION_PATHS)
    {
        let raw = fs::read(spec.join(name)).unwrap();
        node.0
            .stage_upgrade_object(44, entry.definition, &raw)
            .unwrap();
    }
    node.0
        .stage_upgrade_object(41, rules.hash(), &rules.encode_to_vec())
        .unwrap();
    node.0
        .stage_upgrade_object(42, rules.formats, &documents.formats().encode_to_vec())
        .unwrap();
    for pin in nacre_rules::ARTIFACTS {
        fs::copy(
            path.join("tokenizer").join(pin.name),
            path.join("upgrades").join(pin.name),
        )
        .unwrap();
    }
    let fixture = nacre_replay::fixture_genesis_objects(spec.parent().unwrap()).unwrap();
    for (kind, name, id) in [
        (33, "RewardTable", rules.reward_table),
        (34, "Tokenizer", rules.tokenizer),
        (36, "Scorer", rules.scorer),
        (37, "Coefficients", nacre_rules::COEFFICIENTS_HASH),
        (
            38,
            "InverseRoot",
            nacre_rules::ScorerBundle::pinned()
                .unwrap()
                .inverse_root_id(),
        ),
    ] {
        node.0
            .stage_upgrade_object(kind, id, fixture.get(name, &id).unwrap().wire())
            .unwrap();
    }
}

fn action(proposal: &Proposal) -> Vec<u8> {
    let mut wire = vec![50];
    proposal.encode(&mut wire);
    wire
}

#[tokio::test]
async fn historical_upgrade_proposal_reference() {
    use crate::local::human_tx::op39::tests::Bindings;
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};

    let (_tree, launcher) = fixture();
    let path = launcher.data_path();
    copy_node_catalog(path);
    copy_tokenizer(path);
    let (bundle, _) = super::grant_fixture::short_definition_with(
        path,
        &[(6, "InitialTarget", 1), (6, "Floor", 1)],
    );
    let options = Options::from_fields(&object([])).unwrap();
    let (mut node, lock) = open(&launcher, &options, &Headroom(u128::MAX)).unwrap();
    let secret = HybridSecretKey::from_seeds(&[59; 32], &[60; 32]).unwrap();
    let auth = AuthRule::Single(Box::new(secret.public_key().unwrap()));
    let account = h(HashContext::Account, &auth.encode_to_vec());
    let mut funded = Account::with_balance(50_000_000_000);
    funded.auth = Some(auth);
    node.0.fixture_advance(1, PAYOUT).unwrap();
    node.0
        .fixture_fund_published_accounts([(account, funded)])
        .unwrap();
    stage_dependencies(&node, path, &bundle);
    let proposal = node
        .0
        .fixture_upgrade_proposal(&bundle.rules, "Historical read", 0, 4033, 6049)
        .unwrap();
    node.0
        .fixture_post_actions(PAYOUT, &secret, &[action(&proposal)])
        .unwrap();
    let origin = node.0.read(Select::Head).unwrap().at();
    let issued = origin.height + 40;
    node.0.fixture_advance(issued - 1, PAYOUT).unwrap();
    let net = Net::new(origin.network, origin.fork).unwrap();
    let mut bindings = Bindings::open(
        launcher,
        node,
        lock,
        net,
        &["upgrade/proposals", "jobs/read"],
    );
    let source = json!({"source":{"at":at_json(origin)}});
    let listed = bindings.call("upgrade/proposals", source.clone()).await;
    assert_eq!(listed["ok"], true, "{listed}");
    let reference = &listed["data"]["items"][0];
    assert_eq!(reference["id"], hex(proposal.hash()));
    let read = json!({"id":reference["id"],"offset":"0","length":4096});
    let expected = URL_SAFE_NO_PAD.encode(proposal.encode_to_vec());
    let result = bindings.call("jobs/read", read.clone()).await;
    assert_eq!(result["data"], expected, "{result}");

    bindings.node(|node, _| node.0.fixture_advance(issued, PAYOUT).unwrap());
    let reissued = bindings
        .call("upgrade/proposals", json!({"source":{"head":true}}))
        .await;
    assert_eq!(reissued["ok"], true, "{reissued}");
    assert_eq!(&reissued["data"]["items"][0], reference);
    bindings.node(|node, _| {
        let parent = node.0.read(Select::Height(issued - 1)).unwrap().at();
        let replacement = node
            .0
            .stage_fixture_payment(parent.block_id, [73; 32])
            .unwrap();
        let switched = node.0.fixture_select(replacement).unwrap();
        assert_eq!(switched.common_height, parent.height);
        assert_eq!(switched.detach.len(), 1);
        assert_eq!(switched.attach, vec![replacement]);
    });
    let result = bindings.call("jobs/read", read.clone()).await;
    assert_eq!(result["data"], expected, "{result}");

    bindings.node(|node, _| node.0.fixture_advance(issued + 24, PAYOUT).unwrap());
    let result = bindings.call("jobs/read", read.clone()).await;
    assert_eq!(result["data"], expected, "{result}");
    bindings.node(|node, _| node.0.fixture_advance(issued + 25, PAYOUT).unwrap());
    let expired = bindings.call("jobs/read", read.clone()).await;
    assert_eq!(expired["error"]["code"], "not-found", "{expired}");
    assert_eq!(bindings.call("upgrade/proposals", source).await, listed);
    assert_eq!(bindings.call("jobs/read", read).await["data"], expected);
}

pub(in crate::local) fn serve(root: &Path) {
    let path = root.join("data");
    let config = Root::test_approved(&root.join("account/.nacre"));
    let launcher = Launcher::from_config(&config, &path).unwrap();
    let (bundle, _) = super::grant_fixture::short_definition_with(
        &path,
        &[(6, "InitialTarget", 1), (6, "Floor", 1)],
    );
    let data = launcher.root(RootKind::Data).unwrap();
    let options = Options::from_fields(&object([])).unwrap();
    let (mut node, lock) = open(&launcher, &options, &Headroom(u128::MAX)).unwrap();
    let secret = HybridSecretKey::from_seeds(&[59; 32], &[60; 32]).unwrap();
    let auth = AuthRule::Single(Box::new(secret.public_key().unwrap()));
    let account = h(HashContext::Account, &auth.encode_to_vec());
    let mut funded = Account::with_balance(50_000_000_000);
    funded.auth = Some(auth);
    node.0.fixture_advance(1, PAYOUT).unwrap();
    node.0
        .fixture_fund_published_accounts([(account, funded)])
        .unwrap();
    stage_dependencies(&node, &path, &bundle);
    let proposal = |title, bit, start, timeout| {
        node.0
            .fixture_upgrade_proposal(&bundle.rules, title, bit, start, timeout)
            .unwrap()
    };
    let expired = proposal("Empty window", 0, 4033, 6049);
    let refund = proposal("Refund window", 1, 6049, 8065);
    let lock_in = proposal("Reused bit", 0, 8065, 10081);
    node.0
        .fixture_post_actions(PAYOUT, &secret, &[action(&expired), action(&refund)])
        .unwrap();
    let at = node.0.read(Select::Head).unwrap().at();
    let net = Net::new(at.network, at.fork).unwrap();
    let auth = Auth::start_locked(data, config, net, lock).unwrap();
    let journal = Journal::open(data).unwrap();
    let admission = Arc::new(Admission::new(auth, journal, node, Hosting::Standalone));
    runtime().unwrap().block_on(async {
        let listeners = Listeners::bind(0, data, &path, &path).await.unwrap();
        event(
            json!({"tcp":listeners.tcp_addr().to_string(), "at":at_json(at),
            "account":hex(account), "expired":hex(expired.hash()),
            "refund":hex(refund.hash()), "lock":hex(lock_in.hash())}),
        );
        let (stop, shutdown) = tokio::sync::watch::channel(false);
        let limit = listeners.connection_limit(None).unwrap();
        let serve = listeners.serve_host(limit, Arc::clone(&admission), shutdown);
        let commands = async {
            let mut lines = tokio::io::BufReader::new(tokio::io::stdin()).lines();
            while let Some(command) = lines.next_line().await.unwrap() {
                event(
                    admission
                        .update(|_, node| {
                            match command.as_str() {
                                "timeout" => {
                                    node.0.fixture_advance(3, PAYOUT).unwrap();
                                    node.0.fixture_signal_clock(4033, &[]).unwrap();
                                    node.0.fixture_signal_clock(6048, &[]).unwrap();
                                }
                                "reuse" => {
                                    node.0.fixture_signal_clock(6049, &[]).unwrap();
                                    node.0
                                        .fixture_post_actions(PAYOUT, &secret, &[action(&lock_in)])
                                        .unwrap();
                                }
                                "refund-gain" => {
                                    node.0.fixture_advance(5, PAYOUT).unwrap();
                                    node.0
                                        .fixture_signal_clock(6050, &[(2, 10_000), (0, 90_000)])
                                        .unwrap();
                                }
                                "refund-close" => {
                                    node.0.fixture_advance(6, PAYOUT).unwrap();
                                    node.0.fixture_signal_clock(8064, &[]).unwrap();
                                }
                                "lock-close" => {
                                    node.0.fixture_signal_clock(8065, &[]).unwrap();
                                    node.0.fixture_advance(7, PAYOUT).unwrap();
                                    node.0
                                        .fixture_signal_clock(8066, &[(1, 90_000), (0, 10_000)])
                                        .unwrap();
                                    node.0.fixture_signal_clock(10080, &[]).unwrap();
                                }
                                _ => panic!("unknown signal fixture command"),
                            }
                            at_json(node.0.read(Select::Head).unwrap().at())
                        })
                        .unwrap(),
                );
            }
            stop.send(true).unwrap();
        };
        let (result, ()) = tokio::join!(serve, commands);
        result.unwrap();
    });
}
