//! The foreground split boundary with disposable funding and simulated votes.

use std::{collections::BTreeMap, os::unix::fs::DirBuilderExt};

use nacre_codec::{Decode, Encode, HashContext, SortedSet, h};
use nacre_crypto::HybridSecretKey;
use nacre_ledger::{Account, AuthRule};
use nacre_order::node::BlockInput;
use nacre_rules::{GenesisBundle, ParameterTable, Proposal, RuleSet};
use tokio::io::AsyncBufReadExt;

use super::*;
use crate::local::{
    admit::JobBinding,
    fixture_daemon::event,
    human_tx::{
        self,
        op40::tests::{at_json, hex},
        op65,
    },
    jobs::Caps,
    objects::Reference,
    owners::api_hasher,
    service_fixture::{Service, key},
    tabs,
};

const ACTIVATION: u64 = 10081;
const LOCK: u64 = 8065;
const FIXTURE_ACTIVATION: u64 = 4;
const PAYOUT: Hash = [72; 32];
const JOB: Hash = [73; 32];
const TAB: Hash = [76; 32];
const CLIENT: Hash = [77; 32];

fn saved_total(node: &mut Node, net: Net, principals: [Invoker<'_>; 2]) -> serde_json::Value {
    let response = Service::new(
        net,
        [78; 32],
        1,
        [79; 32],
        TAB,
        1,
        &[11],
        1,
        7,
        [1_000_001, 1_000_001],
        None,
    );
    let bytes = response.response();
    let mut hasher = api_hasher("Response");
    hasher.update(&bytes);
    let id = hasher.finalize();
    let reference = Reference::declared("Response", bytes.len() as u64, id).unwrap();
    let pin = node.0.read(Select::Head).unwrap();
    for invoker in principals {
        node.7
            .publisher_mut()
            .scoped(invoker.principal, &pin, None)
            .retain_checked(reference, &mut bytes.as_slice())
            .unwrap();
    }
    let dir = node.19.tabs_dir().unwrap();
    tabs::begin(&dir, net, TAB, &response.request, &response.quote).unwrap();
    let pending = tabs::load(&dir, TAB).unwrap();
    let checked = tabs::Checked {
        tab: TAB,
        net,
        seq: 1,
        total: 3,
        cost: 3,
        response: id,
    };
    let signed = tabs::sign(&checked, &key(13)).unwrap();
    tabs::commit(&dir, &pending, &checked, &signed).unwrap();
    json!({"tab":hex(TAB),"response":{"id":hex(id),"bytes":bytes.len().to_string(),"type":"Response"},
        "budget":{"account":hex(CLIENT),"key_id":0,"fee_cap":"0","spend_cap":"0","expiry":"10090","requests":1}})
}

fn propose(
    node: &mut Node,
    bundle: &GenesisBundle,
    table: &ParameterTable,
    root: &Path,
) -> Proposal {
    let key = HybridSecretKey::from_seeds(&[59; 32], &[60; 32]).unwrap();
    let auth = AuthRule::Single(Box::new(key.public_key().unwrap()));
    let account = h(HashContext::Account, &auth.encode_to_vec());
    let mut funded = Account::with_balance(50_000_000_000);
    funded.auth = Some(auth);
    node.0.fixture_advance(1, PAYOUT).unwrap();
    node.0
        .fixture_fund_published_accounts([(account, funded)])
        .unwrap();

    let mut proposal = node
        .0
        .fixture_upgrade_proposal(&bundle.rules, "Unsupported successor", 0, 6049, LOCK)
        .unwrap();
    let table = table.with_values(&[(8, "ScoreDeposit", 100_001)]).unwrap();
    let successor = RuleSet {
        predecessor: bundle.rules.hash(),
        spec_hash: proposal.spec,
        parameters: table.hash(),
        ..bundle.rules.clone()
    };
    node.0
        .stage_upgrade_object(32, successor.parameters, &table.encode_to_vec())
        .unwrap();
    node.0
        .stage_upgrade_object(41, successor.hash(), &successor.encode_to_vec())
        .unwrap();
    let mut roots = proposal.roots.as_slice().to_vec();
    roots.retain(|id| *id != proposal.successor && *id != bundle.rules.parameters);
    roots.extend([successor.hash(), successor.parameters]);
    roots.sort_unstable();
    proposal.roots = SortedSet::new(roots).unwrap();
    proposal.successor = successor.hash();
    let header = root.join("proposal.header");
    let body = root.join("proposal.body");
    if header.exists() {
        node.0
            .stage(BlockInput {
                header: fs::read(header).unwrap(),
                body: fs::read(body).unwrap(),
                payloads: Default::default(),
            })
            .unwrap();
        node.0.follow([]).unwrap();
    } else {
        let mut action = vec![50];
        proposal.encode(&mut action);
        node.0
            .fixture_post_actions(PAYOUT, &key, &[action])
            .unwrap();
        let input = node.0.read(Select::Head).unwrap().inputs().unwrap();
        assert!(input.payloads.is_empty());
        fs::write(header, input.header).unwrap();
        fs::write(body, input.body).unwrap();
    }
    proposal
}

pub(in crate::local) fn serve(root: &Path, principals: [Invoker<'_>; 2]) {
    let path = root.join("data");
    let config = Root::test_approved(&root.join("account/.nacre"));
    let launcher = Launcher::from_config(&config, &path).unwrap();
    let (bundle, table) = super::grant_fixture::short_definition_with(
        &path,
        &[(6, "InitialTarget", 1), (6, "Floor", 1)],
    );
    let data = launcher.root(RootKind::Data).unwrap();
    let service = data.create_dir("service").unwrap();
    let options = Options::from_fields(&object([])).unwrap();
    let (mut node, lock) = open(&launcher, &options, &Headroom(u128::MAX)).unwrap();
    let splits = node.18.decisions().unwrap();
    let fresh = !splits.is_empty();
    super::signal_window::stage_dependencies(&node, &path, &bundle);
    let proposal = propose(&mut node, &bundle, &table, root).hash();
    // Close the logical vote window at its actual protocol heights. Only
    // the idle delay and vote gains are simulated in this short history.
    node.0.fixture_signal_clock(6049, &[]).unwrap();
    node.0
        .fixture_signal_clock(LOCK - 1, &[(1, 90_000), (0, 10_000)])
        .unwrap();
    let locked = node.0.fixture_upgrade_status_at(LOCK).unwrap().unwrap();
    assert_eq!(locked.activation, ACTIVATION);
    assert!(!locked.supported && !locked.missing_rules);
    let boundary = node
        .0
        .fixture_upgrade_status_at(ACTIVATION - 1)
        .unwrap()
        .unwrap();
    assert!(boundary.missing_rules);
    let lock_at = node.0.read(Select::Head).unwrap().at();
    if fresh {
        node.0.fixture_compact_upgrade_delay(proposal).unwrap();
        node.0
            .fixture_advance(FIXTURE_ACTIVATION - 1, PAYOUT)
            .unwrap();
        let parent = node.0.read(Select::Head).unwrap().at();
        assert_eq!(splits[0].parent, parent.block_id);
        assert!(node.0.upgrade_status().unwrap().unwrap().rejecting_split);
        node.0.fixture_activate_rejection(PAYOUT).unwrap();
    } else {
        let pin = node.0.read(Select::Head).unwrap();
        for principal in principals {
            node.7
                .queue(
                    JobBinding {
                        id: JOB,
                        net: Net::new(lock_at.network, lock_at.fork).unwrap(),
                        grant: None,
                        hosting: Hosting::Standalone,
                    },
                    principal.principal,
                    &pin,
                    Caps {
                        requests: 1,
                        fee_cap: 0,
                        spend_cap: 0,
                        expiry: None,
                    },
                    1,
                    None,
                )
                .unwrap();
        }
        node.18
            .queue([74; 32], b"pending governance transaction")
            .unwrap();
        human_tx::enqueue(data, [75; 32], b"pending payment", || Ok(())).unwrap();
    }
    let at = node.0.read(Select::Head).unwrap().at();
    let net = Net::new(at.network, at.fork).unwrap();
    load_network(&mut node, net).unwrap();
    let grants = principals.iter().zip([80, 81]).map(|(invoker, grant)| json!({
        "principal":invoker.principal,"network":at.network,"fork":at.fork,"account":hex(CLIENT),
        "tab":hex(TAB),"grant":hex([grant;32]),"requests":8,"spend":"0","expiry":10090,
    })).collect::<Vec<_>>();
    private::replace(
        &service,
        "policy.json",
        json!({"version":1,"tabs":grants}).to_string().as_bytes(),
    )
    .unwrap();
    let retry = if fresh {
        serde_json::Value::Null
    } else {
        saved_total(&mut node, net, principals)
    };
    // The host's read allowlist for agents, as a node start reads it.
    let reads = crate::local::agent_reads::read(&config).unwrap();
    let auth = Auth::start_locked(data, config, net, lock).unwrap();
    let mut journal = Journal::open(data).unwrap();
    node.19.provision(&mut journal, net).unwrap();
    let shutdown = node.6.subscribe();
    let admission = Arc::new(
        Admission::new(auth, journal, node, Hosting::Standalone)
            .with_reads(reads.unwrap_or_default()),
    );
    runtime().unwrap().block_on(async {
        let listeners = Listeners::bind(0, data, &path, &path).await.unwrap();
        event(json!({"tcp":listeners.tcp_addr().to_string(), "at":at_json(at), "proposal":hex(proposal), "job":hex(JOB), "retry":retry}));
        let limit = listeners.connection_limit(None).unwrap();
        let served = listeners.serve_host(limit, Arc::clone(&admission), shutdown);
        let mut lines = tokio::io::BufReader::new(tokio::io::stdin()).lines();
        let (result, ()) = tokio::join!(served, async {
            if !fresh {
                assert_eq!(lines.next_line().await.unwrap().as_deref(), Some("boundary"));
                event(admission.update(|_, node| {
                    node.0.fixture_compact_upgrade_delay(proposal).unwrap();
                    node.0.fixture_advance(FIXTURE_ACTIVATION - 1, PAYOUT).unwrap();
                    at_json(node.0.read(Select::Head).unwrap().at())
                }).unwrap());
            }
        });
        result.unwrap();
        if fresh {
            return;
        }
        // The listeners have stopped. Keep the writer lock and the checked
        // fixture in memory while exercising the same review and save as the
        // terminal CLI. The artificial funding is absent during disk replay.
        let (selection, review) = admission.update(|_, node| {
            let at = node.0.read(Select::Head).unwrap().at();
            let order = nacre_order::OrderParameters::from_table(&table).unwrap();
            op65::prepare(&node.0, at, proposal, splits, &order).unwrap()
        }).unwrap();
        let split = selection.last().unwrap();
        event(json!({"split":hex(split.digest), "review":review}));
        for _ in 0..3 {
            let typed = lines.next_line().await.unwrap().unwrap();
            let result = admission.update(|_, node| {
                op65::record(&node.18, &selection, &typed, || {
                    assert!(node.6.check_open().is_err());
                    Ok(())
                })
            }).unwrap();
            event(match result {
                Ok(discarded) => json!({"discarded":discarded}),
                Err(error) => json!({"error":error.details().1.as_str()}),
            });
        }
    });
}

/// One in-process node of the activation fixture. The unsupported upgrade
/// is voted, locked and compacted to activate at [`FIXTURE_ACTIVATION`], and
/// the head is at `head`. Nodes over one `shared` directory reuse one signed
/// proposal block, so their histories are the same block for block.
struct Boundary {
    _tree: TempTree,
    launcher: Launcher,
    node: Node,
    lock: DataLock,
    proposal: Proposal,
}

impl Boundary {
    fn locked(shared: &Path) -> Self {
        Self::locked_with_register_blocks(shared, 2)
    }

    fn locked_with_register_blocks(shared: &Path, register_blocks: u128) -> Self {
        let (tree, launcher) = fixture();
        let path = launcher.data_path().to_owned();
        copy_node_catalog(&path);
        copy_tokenizer(&path);
        // The session approvals are read from here once the node is open.
        fs::DirBuilder::new()
            .mode(0o700)
            .create(path.join("sessions"))
            .unwrap();
        let (bundle, table) = super::grant_fixture::short_definition_with(
            &path,
            &[
                (6, "InitialTarget", 1),
                (6, "Floor", 1),
                (6, "RegisterBlocks", register_blocks),
            ],
        );
        let options = Options::from_fields(&object([])).unwrap();
        let (mut node, lock) = open(&launcher, &options, &Headroom(u128::MAX)).unwrap();
        super::signal_window::stage_dependencies(&node, &path, &bundle);
        let proposal = propose(&mut node, &bundle, &table, shared);
        node.0.fixture_signal_clock(6049, &[]).unwrap();
        node.0
            .fixture_signal_clock(LOCK - 1, &[(1, 90_000), (0, 10_000)])
            .unwrap();
        Self {
            _tree: tree,
            launcher,
            node,
            lock,
            proposal,
        }
    }

    fn new(shared: &Path, head: u64) -> Self {
        let mut boundary = Self::locked(shared);
        boundary
            .node
            .0
            .fixture_compact_upgrade_delay(boundary.proposal.hash())
            .unwrap();
        if head > FIXTURE_ACTIVATION - 2 {
            boundary.node.0.fixture_advance(head, PAYOUT).unwrap();
        }
        assert_eq!(boundary.at().height, head);
        boundary
    }

    fn at(&self) -> At {
        self.node.0.read(Select::Head).unwrap().at()
    }

    fn genesis(&self) -> Hash {
        self.node.0.read(Select::Height(0)).unwrap().at().block_id
    }

    /// The checked owner copies through the head, as a peer serves them.
    fn owners(&self) -> Claimed {
        let mut claimed = Claimed::default();
        claimed.ids.push(self.genesis());
        for height in 1..=self.at().height {
            let read = self.node.0.read(Select::Height(height)).unwrap();
            claimed.append(&read.inputs().unwrap());
        }
        claimed
    }

    /// The daemon's admission over this node, provisioned for `net` only,
    /// as a start in that domain leaves it.
    fn admission(self, net: Net) -> (Launcher, TempTree, Arc<Admission<Node>>) {
        let data = self.launcher.root(RootKind::Data).unwrap();
        let auth =
            Auth::start_locked(data, self.launcher.config().clone(), net, self.lock).unwrap();
        let mut journal = Journal::open(data).unwrap();
        self.node.13.provision(&mut journal, net).unwrap();
        self.node.19.provision(&mut journal, net).unwrap();
        self.node.20.provision(&mut journal, net).unwrap();
        let admission = Admission::new(auth, journal, self.node, Hosting::Standalone);
        (self.launcher, self._tree, Arc::new(admission))
    }
}

#[test]
fn a_cancelled_registration_does_not_hide_the_new_queue() {
    use crate::{
        local::training_host::{TrainingHost, local_registrations},
        training::enroll,
    };

    let shared = TempTree::new();
    let mut boundary = Boundary::locked_with_register_blocks(&shared.0, 3);
    let node = &mut boundary.node;
    let proposal = boundary.proposal.hash();
    node.0.fixture_compact_upgrade_delay(proposal).unwrap();
    let start = FIXTURE_ACTIVATION - 1;
    node.0.fixture_advance(start, PAYOUT).unwrap();
    let pin = node.0.read(Select::Head).unwrap();
    let previous = pin.training_trial(start).unwrap();
    let at = pin.at();
    let digest = crate::local::upgrades::split_digest(
        at.network,
        at.fork,
        FIXTURE_ACTIVATION,
        proposal,
        &std::collections::BTreeSet::from([at.fork]),
    )
    .unwrap();
    node.0
        .fixture_select_rejection(nacre_order::Rejection {
            activation: FIXTURE_ACTIVATION,
            parent: at.block_id,
            proposal,
            artifact: boundary.proposal.artifact,
            digest,
        })
        .unwrap();
    node.0.fixture_activate_rejection(PAYOUT).unwrap();
    let pin = node.0.read(Select::Head).unwrap();
    let next = pin.at().height + 1;
    assert_eq!(previous.heights.c, next);
    assert!(pin.training_landing(start).is_err());
    let current = pin.next_registration().unwrap().trial;

    let training = node.2.create_dir("training").unwrap();
    let queue = |signed: &[u8], author: Hash, trial: nacre_order::Trial| {
        let id = h(HashContext::Commit, signed);
        private::replace(&training, &format!("queued-{}.nbe", hex(id)), signed).unwrap();
        let progress = enroll::Progress {
            intent: enroll::Intent {
                attempt: id,
                grant: [0; 32],
                job: id,
                parent: trial.anchor,
            },
            delivery: enroll::Delivery::Acknowledged,
            exposed: true,
            inclusion: enroll::Inclusion::Unindexed,
            ever_included: false,
            resend_started: false,
        };
        let terms = json!({"id":id,"core_id":id,"author":author,"payer":author,"fee":0,
            "start":trial.heights.a,"close":trial.heights.c,"landing":trial.heights.b});
        (id, json!({"id":id,"terms":terms,"progress":progress}))
    };
    let old = b"queued before cancellation";
    let fresh = b"queued for the next trial";
    let (old_id, old_row) = queue(old, [81; 32], previous);
    let (fresh_id, fresh_row) = queue(fresh, [82; 32], current);
    let rows = serde_json::to_vec(&[old_row, fresh_row]).unwrap();
    private::replace(&training, "enrollments.json", &rows).unwrap();
    node.13 = TrainingHost::open(&node.2).unwrap();
    assert_eq!(
        local_registrations(node, &pin, next).unwrap(),
        [(fresh_id, fresh.to_vec())]
    );
    assert_eq!(
        private::read(&training, &format!("queued-{}.nbe", hex(old_id)), 1024).unwrap(),
        old
    );
}

#[test]
fn finality_conflict_preserves_the_locked_upgrade_notice() {
    let shared = TempTree::new();
    let mut boundary = Boundary::locked(&shared.0);
    let genesis = boundary.genesis();
    let node = &mut boundary.node;
    node.0.fixture_advance(25, PAYOUT).unwrap();
    node.0
        .fixture_compact_upgrade_delay(boundary.proposal.hash())
        .unwrap();
    node.0.fixture_advance(26, PAYOUT).unwrap();
    let status = |node: &Node| {
        let pin = node.0.read_status().unwrap();
        crate::local::status::local(node, &pin).unwrap()
    };
    let initial = status(node);
    let warning = text(&initial, "warning").unwrap();
    let notice = "Stopped before activation 27";
    assert!(warning.contains(notice), "{warning}");

    let mut alternative = genesis;
    for _ in 1..=27 {
        alternative = node.0.stage_fixture_payment(alternative, [79; 32]).unwrap();
    }
    assert!(matches!(
        node.0.follow([]),
        Err(nacre_order::node::Failure::Conflict(_))
    ));
    let stopped = status(node);
    assert_eq!(stopped.get("head"), initial.get("head"));
    assert!(
        stopped
            .get("finality_conflict")
            .unwrap()
            .get("alternative")
            .is_some()
    );
    let warning = text(&stopped, "warning").unwrap();
    assert!(warning.contains("pending explicit recovery"), "{warning}");
    assert!(warning.contains(notice), "{warning}");
    assert!(matches!(
        node.0.upgrade_status(),
        Err(nacre_order::node::Failure::Conflict(_))
    ));
}

/// A peer that advertises `ids` and answers Get from `raw` owner copies.
#[derive(Default)]
struct Claimed {
    ids: Vec<Hash>,
    raw: BTreeMap<(u8, Hash), Vec<u8>>,
    route: Option<nacre_p2p::Route>,
}

impl Claimed {
    const KEY: Hash = [0x71; 32];

    fn append(&mut self, input: &BlockInput) {
        let header = nacre_order::BlockHeader::decode_exact(&input.header).unwrap();
        assert_eq!(self.ids.last(), Some(&header.parent));
        self.ids.push(header.id());
        self.raw.insert((5, header.id()), input.header.clone());
        self.raw.insert((6, header.body_id), input.body.clone());
        for (&id, raw) in &input.payloads {
            self.raw.insert((20, id), raw.clone());
        }
    }
}

impl crate::proofs::sync::Wire for Claimed {
    fn generation(&self) -> u64 {
        1
    }

    fn locate(
        &mut self,
        _: crate::proofs::sync::Peer,
        query: &nacre_p2p::Locate,
    ) -> Result<nacre_p2p::SidecarMessage, crate::proofs::sync::Error> {
        let route = self.route.unwrap();
        let ids = &self.ids;
        let page = query
            .reply(route, |height| {
                ids.get(usize::try_from(height).ok()?).copied()
            })
            .unwrap();
        Ok(nacre_p2p::SidecarMessage::ReceiveControl {
            route,
            peer: Self::KEY,
            packet: nacre_p2p::Control::Page(page),
        })
    }

    fn fetch(
        &mut self,
        _: crate::proofs::sync::Peer,
        get: nacre_p2p::Get,
    ) -> Result<nacre_p2p::SidecarMessage, crate::proofs::sync::Error> {
        let rest = self
            .raw
            .get(&(get.kind, get.id))
            .and_then(|raw| Some((raw.len(), raw.get(usize::try_from(get.offset).ok()?..)?)));
        let data = match rest {
            Some((total, rest)) => nacre_p2p::Data {
                get,
                total: total as u64,
                content: Some(
                    nacre_p2p::Part::new(rest[..rest.len().min(get.length as usize)].to_vec())
                        .unwrap(),
                ),
            },
            None => nacre_p2p::Data {
                get,
                total: 0,
                content: None,
            },
        };
        Ok(nacre_p2p::SidecarMessage::FetchResult {
            route: self.route.unwrap(),
            peer: Self::KEY,
            data,
        })
    }

    fn invalid_copy(&mut self, _: crate::proofs::sync::Peer) {
        panic!("the peer served an invalid copy");
    }
}

fn text(value: &crate::local::codec::Value, field: &str) -> Option<String> {
    value
        .get(field)
        .and_then(crate::local::codec::Value::as_str)
        .map(str::to_owned)
}

/// One follow round of `admission` against `peer` on the `hello` topic.
fn follow_round(
    admission: &Admission<Node>,
    launcher: &Launcher,
    hello: Hello,
    peer: &mut Claimed,
) -> Result<bool, ()> {
    peer.route = Some(hello.route);
    let remote = hello.encode_to_vec();
    let storage = launcher.data_path().to_owned();
    crate::local::follow::test_round(admission, &storage, hello, (Claimed::KEY, &remote), peer)
}

/// At the activation parent of an upgrade whose rules are missing the
/// node is read-only and refuses every start of the page's miner, so the
/// setup read offers none: it shows the miner stopped, with the refusal as
/// its problem. The setup read itself stays usable.
#[test]
fn a_read_only_node_offers_no_page_start() {
    use crate::local::codec::Value;
    let shared = TempTree::new();
    let boundary = Boundary::new(&shared.0, FIXTURE_ACTIVATION - 1);
    assert_eq!(boundary.node.check_writable(), Err(Code::Unsupported));
    let _orders = boundary
        .node
        .22
        .take_orders(boundary.launcher.config().clone(), [4; 32]);
    let shown = crate::local::page_actions::setup_reply(&boundary.node).unwrap();
    let field = |name: &str| shown.get(name).cloned();
    assert_eq!(field("available"), Some(Value::Bool(true)));
    assert_eq!(field("running"), Some(Value::Bool(false)));
    assert_eq!(field("state"), Some(Value::String("stopped".into())));
    assert_eq!(field("problem"), Some(Value::String("unsupported".into())));
    assert_eq!(field("blocked"), Some(Value::Bool(true)));
}

/// The follower starts at 10079 and its peer
/// advertises through 10081, the activation of an upgrade this software
/// does not support. The candidate ends at the checked 10080, which is
/// selected, and the published activation parent makes the node read-only.
#[test]
fn unsupported_successor_ends_the_candidate_at_its_checked_parent() {
    let shared = TempTree::new();
    let peer = Boundary::new(&shared.0, FIXTURE_ACTIVATION - 1);
    let follower = Boundary::new(&shared.0, FIXTURE_ACTIVATION - 2);
    let mut claimed = peer.owners();
    let parent = peer.at();
    // Any child of the activation parent: this archive cannot check one.
    let mut child = nacre_order::BlockHeader::decode_exact(
        &peer
            .node
            .0
            .read(Select::Head)
            .unwrap()
            .inputs()
            .unwrap()
            .header,
    )
    .unwrap();
    child.parent = parent.block_id;
    child.height = FIXTURE_ACTIVATION;
    claimed.ids.push(child.id());
    claimed.raw.insert((5, child.id()), child.encode_to_vec());
    let start = follower.at();
    assert_eq!(start.height, FIXTURE_ACTIVATION - 2);
    assert_eq!(follower.node.check_writable(), Ok(()));
    let genesis = follower.genesis();
    let net = Net::new(start.network, start.fork).unwrap();
    let (launcher, _tree, admission) = follower.admission(net);
    let hello = checked_domain(start, genesis, nacre_p2p::DataProtocol::Origin, &[]).unwrap();
    let progressed = follow_round(&admission, &launcher, hello, &mut claimed);
    let (head, writable, warning) = admission
        .update(|_, node| {
            let pin = node.0.read_status().unwrap();
            let status = crate::local::status::local(node, &pin).unwrap();
            let warning = text(&status, "warning").unwrap_or_default();
            (pin.snapshot().head, node.check_writable(), warning)
        })
        .unwrap();
    assert_eq!(head, parent, "the checked 10080 was not selected");
    assert_eq!(progressed, Ok(true));
    assert_eq!(writable, Err(Code::Unsupported));
    assert!(
        // Other live notices (for example VM preparation) may come first.
        warning.contains("Stopped before activation 4"),
        "{warning}"
    );
}

/// As above, but the peer
/// advertises a child of the activation parent and never supplies its
/// header. The candidate ends as soon as the checked 10080 is staged, so
/// nothing waits for that header and 10080 is selected.
#[test]
fn unsupported_boundary_ends_before_the_child_is_fetched() {
    let shared = TempTree::new();
    let peer = Boundary::new(&shared.0, FIXTURE_ACTIVATION - 1);
    let follower = Boundary::new(&shared.0, FIXTURE_ACTIVATION - 2);
    let mut claimed = peer.owners();
    let parent = peer.at();
    // Only the child's ID is advertised. No copy of it is served.
    claimed.ids.push([0x5c; 32]);
    let start = follower.at();
    assert_eq!(start.height, FIXTURE_ACTIVATION - 2);
    assert_eq!(follower.node.check_writable(), Ok(()));
    let genesis = follower.genesis();
    let net = Net::new(start.network, start.fork).unwrap();
    let (launcher, _tree, admission) = follower.admission(net);
    let hello = checked_domain(start, genesis, nacre_p2p::DataProtocol::Origin, &[]).unwrap();
    let progressed = follow_round(&admission, &launcher, hello, &mut claimed);
    let (head, writable) = admission
        .update(|_, node| {
            (
                node.0.read(Select::Head).unwrap().at(),
                node.check_writable(),
            )
        })
        .unwrap();
    assert_eq!(head, parent, "the candidate waited for the child header");
    assert_eq!(progressed, Ok(true));
    assert_eq!(writable, Err(Code::Unsupported));
}

/// Two staged histories beat
/// the pinned one and diverge before its pin. The operator keeps the
/// selected history against the stronger one. The next start applies that
/// choice, removes the consumed decision and goes on stopped on the other
/// history, which needs a choice of its own.
#[test]
fn the_start_after_a_choice_stops_on_the_next_contradicting_history() {
    let (_tree, launcher) = fixture();
    let path = launcher.data_path().to_owned();
    copy_node_catalog(&path);
    copy_tokenizer(&path);
    super::grant_fixture::short_definition(&path);
    let options = Options::from_fields(&object([])).unwrap();
    let (mut node, lock) = open(&launcher, &options, &Headroom(u128::MAX)).unwrap();
    let genesis = node.0.read(Select::Height(0)).unwrap().at().block_id;
    let history = |node: &mut Node, length: usize, payout: Hash| {
        let mut tip = genesis;
        for _ in 0..length {
            tip = node.0.stage_fixture_payment(tip, payout).unwrap();
        }
        tip
    };
    let selected = history(&mut node, 25, [0xf0; 32]);
    node.0.follow([]).unwrap();
    let other = history(&mut node, 26, [0x73; 32]);
    let stronger = history(&mut node, 27, [0x74; 32]);
    assert!(matches!(
        node.0.follow([]),
        Err(nacre_order::node::Failure::Conflict(_))
    ));
    let choice = node.0.finality_choice().unwrap().unwrap();
    assert_eq!(choice.alternative.tip.block_id, stronger);
    crate::local::finality::record_choice(&node.18, &choice, nacre_order::node::History::Selected)
        .unwrap();
    let decision = path.join("governance").join("finality.json");
    assert!(decision.exists());
    drop(node);
    drop(lock);

    let (node, _lock) = open(&launcher, &options, &Headroom(u128::MAX)).unwrap();
    assert!(!decision.exists(), "the consumed decision stayed");
    let next = node.0.finality_choice().unwrap().unwrap();
    assert_eq!(next.selected.tip.block_id, selected);
    assert_eq!(next.alternative.tip.block_id, other);
    assert!(node.0.excluded(stronger) && !node.0.excluded(other));
}

/// The operator keeps the
/// selected history, and a peer keeps advertising exactly the declined tip.
/// The declined blocks stay staged, yet neither a candidate saved before
/// the choice nor a new page skips them as checked: each round counts a
/// rejected branch, which the status warning reports.
#[test]
fn a_peer_serving_the_declined_history_is_a_rejected_branch() {
    let plain = || {
        let (tree, launcher) = fixture();
        let path = launcher.data_path().to_owned();
        copy_node_catalog(&path);
        copy_tokenizer(&path);
        super::grant_fixture::short_definition(&path);
        let options = Options::from_fields(&object([])).unwrap();
        let (node, lock) = open(&launcher, &options, &Headroom(u128::MAX)).unwrap();
        (tree, launcher, node, lock)
    };
    // The declined history, 26 blocks from genesis, comes from another node.
    let (_producer_tree, _producer, mut producer, _producer_lock) = plain();
    let genesis = producer.0.read(Select::Height(0)).unwrap().at();
    let mut declined = Claimed::default();
    declined.ids.push(genesis.block_id);
    let mut inputs = Vec::new();
    for _ in 0..26 {
        let parent = *declined.ids.last().unwrap();
        let input = producer.0.fixture_payment(parent, [0x73; 32], &[]).unwrap();
        producer.0.stage(input.clone()).unwrap();
        declined.append(&input);
        inputs.push(input);
    }
    drop(producer);

    // The follower publishes 25 blocks of its own, pinned at height 1. It
    // retains the declined history's first block before pinning, so a peer
    // can deliver a continuation of that checked leaf.
    let (_tree, launcher, mut node, lock) = plain();
    assert_eq!(node.0.read(Select::Height(0)).unwrap().at(), genesis);
    node.0.stage(inputs[0].clone()).unwrap();
    let mut selected = genesis.block_id;
    for _ in 0..25 {
        selected = node.0.stage_fixture_payment(selected, [0xf0; 32]).unwrap();
    }
    node.0.follow([]).unwrap();
    assert_eq!(node.0.checkpoint().0, 1);
    let start = node.0.read(Select::Head).unwrap().at();
    let net = Net::new(start.network, start.fork).unwrap();
    let data = launcher.root(RootKind::Data).unwrap();
    let auth = Auth::start_locked(data, launcher.config().clone(), net, lock).unwrap();
    let mut journal = Journal::open(data).unwrap();
    node.13.provision(&mut journal, net).unwrap();
    node.19.provision(&mut journal, net).unwrap();
    node.20.provision(&mut journal, net).unwrap();
    let admission = Admission::new(auth, journal, node, Hosting::Standalone);
    let hello = checked_domain(
        start,
        genesis.block_id,
        nacre_p2p::DataProtocol::Origin,
        &[],
    )
    .unwrap();
    declined.route = Some(hello.route);
    let remote = hello.encode_to_vec();
    let storage = launcher.data_path().to_owned();
    let round = |peer: &mut Claimed| {
        crate::local::follow::test_round_rejected(
            &admission,
            &storage,
            hello.clone(),
            (Claimed::KEY, &remote),
            peer,
        )
        .map(|(_, rejected)| rejected)
    };

    // The peer withholds the declined history from height 11: the saved
    // candidate checks ten blocks and waits.
    let mut withholding = Claimed {
        ids: declined.ids.clone(),
        raw: declined.raw.clone(),
        route: declined.route,
    };
    for id in &declined.ids[11..] {
        withholding.raw.remove(&(5, *id));
    }
    assert_eq!(round(&mut withholding), Ok(0));
    admission
        .update(|_, node| {
            assert!(node.0.staged(declined.ids[10]) && !node.0.staged(declined.ids[11]));
            assert_eq!(node.0.read(Select::Head).unwrap().at(), start);
            // The rest arrives elsewhere and contradicts the pin. The
            // operator keeps the selected history.
            for input in &inputs[10..] {
                node.0.stage(input.clone()).unwrap();
            }
            assert!(matches!(
                node.0.follow([]),
                Err(nacre_order::node::Failure::Conflict(_))
            ));
            let choice = node.0.finality_choice().unwrap().unwrap();
            assert_eq!(
                choice.alternative.tip.block_id,
                *declined.ids.last().unwrap()
            );
            node.0
                .choose_history(&choice, nacre_order::node::History::Selected)
                .unwrap();
            for id in &declined.ids[1..] {
                assert!(node.0.staged(*id) && node.0.excluded(*id));
            }
        })
        .unwrap();

    // The saved candidate resumes at a declined block, then a new page
    // starts at one. Both are rejected branches, and nothing moves.
    assert_eq!(round(&mut declined), Ok(1));
    assert_eq!(round(&mut declined), Ok(1));
    admission
        .update(|_, node| {
            assert_eq!(node.0.conflict(), None);
            assert_eq!(node.0.read(Select::Head).unwrap().at(), start);
        })
        .unwrap();
}

/// With a saved sync job, a usable peer and the
/// activation parent published, missing rules stop the worker. Status and
/// the saved job then agree: not following, paused, unsupported.
#[test]
fn missing_rules_pause_the_follow_job() {
    let shared = TempTree::new();
    let mut boundary = Boundary::new(&shared.0, FIXTURE_ACTIVATION - 1);
    let at = boundary.at();
    let net = Net::new(at.network, at.fork).unwrap();
    let hello =
        checked_domain(at, boundary.genesis(), nacre_p2p::DataProtocol::Origin, &[]).unwrap();
    assert_eq!(boundary.node.check_writable(), Err(Code::Unsupported));
    boundary.node.17.start("operator", net, JOB).unwrap();
    boundary
        .node
        .16
        .test_source(hello.clone(), Claimed::KEY, hello.clone());
    assert_eq!(boundary.node.16.usable().len(), 1);
    let (launcher, _tree, admission) = boundary.admission(net);
    let session = crate::local::follow::Session::open(launcher.data_path(), hello).unwrap();
    let worker = crate::local::follow::Worker::start(&admission, Some(Ok(session))).unwrap();
    let started = std::time::Instant::now();
    let job = loop {
        let job = admission
            .update(|_, node| node.17.status("operator", net, JOB, at).unwrap())
            .unwrap();
        if text(&job, "state").as_deref() == Some("paused") {
            break job;
        }
        assert!(
            started.elapsed() < std::time::Duration::from_secs(60),
            "the follow job stayed {job:?}"
        );
        std::thread::sleep(std::time::Duration::from_millis(50));
    };
    worker.stop();
    assert_eq!(text(&job, "error").as_deref(), Some("unsupported"));
    let status = admission
        .update(|_, node| {
            let pin = node.0.read_status().unwrap();
            crate::local::status::local(node, &pin).unwrap()
        })
        .unwrap();
    let following = status
        .get("following")
        .and_then(crate::local::codec::Value::as_bool);
    assert_eq!(following, Some(false), "{status:?}");
    assert_eq!(
        text(&status, "follow_reason").as_deref(),
        Some("missing-rules")
    );
    let saved: serde_json::Value =
        serde_json::from_slice(&fs::read(launcher.data_path().join("follow/job.json")).unwrap())
            .unwrap();
    assert_eq!(
        (&saved["state"], &saved["error"]),
        (&json!("paused"), &json!("unsupported"))
    );
}

/// A follower that selected the
/// rejection replays the split block from a peer and publishes the new
/// domain in process. A wallet approval of the new domain then has its
/// journal grant, as it would after a restart.
#[test]
fn split_replay_provisions_the_new_domain_grants() {
    let shared = TempTree::new();
    let mut peer = Boundary::new(&shared.0, FIXTURE_ACTIVATION - 1);
    let mut follower = Boundary::new(&shared.0, FIXTURE_ACTIVATION - 1);
    let parent = follower.at();
    let proposal = follower.proposal.hash();
    let used = std::collections::BTreeSet::from([parent.fork]);
    let digest = crate::local::upgrades::split_digest(
        parent.network,
        parent.fork,
        FIXTURE_ACTIVATION,
        proposal,
        &used,
    )
    .unwrap();
    let split = nacre_order::Rejection {
        activation: FIXTURE_ACTIVATION,
        parent: parent.block_id,
        proposal,
        artifact: follower.proposal.artifact,
        digest,
    };
    peer.node.0.fixture_select_rejection(split.clone()).unwrap();
    let activated = peer.node.0.fixture_activate_rejection(PAYOUT).unwrap();
    follower
        .node
        .0
        .fixture_select_rejection(split.clone())
        .unwrap();
    assert_eq!(follower.node.check_writable(), Ok(()));
    let mut claimed = peer.owners();
    let old = Net::new(parent.network, parent.fork).unwrap();
    let new = Net::new(parent.network, crate::local::upgrades::wire_fork(digest)).unwrap();
    let grants = [(old, [0x51; 32]), (new, [0x52; 32])].map(|(net, grant)| {
        json!({"principal":"operator","network":net.network_id(),"fork":net.fork_id(),
            "account":CLIENT,"key_id":0,"grant":grant,"requests":4,
            "fees":0,"spend":0,"expiry":10_090})
    });
    crate::local::human_tx::op40::tests::write_session_file(
        &follower.launcher,
        "policy.json",
        json!({"version":1,"grants":grants}).to_string().as_bytes(),
        false,
    );
    let genesis = follower.genesis();
    let (launcher, _tree, admission) = follower.admission(old);
    let usage = |grant| {
        admission
            .update_journal(|_, journal| {
                journal
                    .usage(crate::local::journal::GrantId(grant))
                    .map(drop)
            })
            .unwrap()
    };
    assert!(usage([0x51; 32]).is_ok());
    let hello = replay_domain(
        parent,
        genesis,
        nacre_p2p::DataProtocol::Origin,
        std::slice::from_ref(&split),
    )
    .unwrap();
    assert_eq!(
        follow_round(&admission, &launcher, hello, &mut claimed),
        Ok(true)
    );
    let (head, active) = admission
        .update(|auth, node| (node.0.read(Select::Head).unwrap().at(), auth.active_net()))
        .unwrap();
    assert_eq!((head.block_id, head.fork), (activated, new.fork_id()));
    assert_eq!(active, new);
    assert!(
        usage([0x52; 32]).is_ok(),
        "the new domain's approval has no journal grant"
    );
}

/// The rejection of the fixture's upgrade at `boundary`'s activation
/// parent, as `upgrade reject` derives it.
fn rejection(boundary: &Boundary) -> nacre_order::Rejection {
    let parent = boundary.at();
    let proposal = boundary.proposal.hash();
    let used = std::collections::BTreeSet::from([parent.fork]);
    let digest = crate::local::upgrades::split_digest(
        parent.network,
        parent.fork,
        FIXTURE_ACTIVATION,
        proposal,
        &used,
    )
    .unwrap();
    nacre_order::Rejection {
        activation: FIXTURE_ACTIVATION,
        parent: parent.block_id,
        proposal,
        artifact: boundary.proposal.artifact,
        digest,
    }
}

/// A follower at the activation parent that selected the rejection, with
/// wallet session grants approved in both domains: `0x51` in the old one
/// and `0x52` in the new one. Returns the follower, its split and the old
/// and new domains.
fn crossing(shared: &Path) -> (Boundary, nacre_order::Rejection, Net, Net) {
    let mut follower = Boundary::new(shared, FIXTURE_ACTIVATION - 1);
    let split = rejection(&follower);
    follower
        .node
        .0
        .fixture_select_rejection(split.clone())
        .unwrap();
    assert_eq!(follower.node.check_writable(), Ok(()));
    let parent = follower.at();
    let old = Net::new(parent.network, parent.fork).unwrap();
    let new = Net::new(
        parent.network,
        crate::local::upgrades::wire_fork(split.digest),
    )
    .unwrap();
    let grants = [(old, [0x51; 32]), (new, [0x52; 32])].map(|(net, grant)| {
        json!({"principal":"operator","network":net.network_id(),"fork":net.fork_id(),
            "account":CLIENT,"key_id":0,"grant":grant,"requests":4,
            "fees":0,"spend":0,"expiry":10_090})
    });
    crate::local::human_tx::op40::tests::write_session_file(
        &follower.launcher,
        "policy.json",
        json!({"version":1,"grants":grants}).to_string().as_bytes(),
        false,
    );
    (follower, split, old, new)
}

/// The split block a peer over `shared`'s history activates with `payout`
/// once it selected `split`.
fn split_block(shared: &Path, split: &nacre_order::Rejection, payout: Hash) -> BlockInput {
    let mut peer = Boundary::new(shared, FIXTURE_ACTIVATION - 1);
    peer.node.0.fixture_select_rejection(split.clone()).unwrap();
    peer.node.0.fixture_activate_rejection(payout).unwrap();
    peer.node.0.read(Select::Head).unwrap().inputs().unwrap()
}

fn block_id(input: &BlockInput) -> Hash {
    nacre_order::BlockHeader::decode_exact(&input.header)
        .unwrap()
        .id()
}

#[test]
fn chat_job_binds_the_active_domain_and_keeps_its_ancestor() {
    use crate::local::{admit::JobBinding, chat, jobs::Caps};

    let shared = TempTree::new();
    let (mut boundary, _, old, new) = crossing(&shared.0);
    let ancestor = boundary.at();
    boundary.node.0.fixture_activate_rejection(PAYOUT).unwrap();
    let node = &mut boundary.node;
    let pin = node.0.read(Select::At(ancestor)).unwrap();
    assert_eq!(pin.snapshot().head.fork, new.fork_id());
    assert_eq!(pin.at().fork, old.fork_id());
    let binding = JobBinding {
        id: [0x73; 32],
        net: new,
        grant: None,
        hosting: Hosting::Standalone,
    };
    node.7
        .queue(
            (binding, chat::OPERATION),
            "operator",
            &pin,
            Caps {
                requests: 1,
                fee_cap: 0,
                spend_cap: 0,
                expiry: None,
            },
            0,
            None,
        )
        .unwrap();
    let progress = node
        .7
        .status_bound("operator", new, &node.0, binding.id, |code| code)
        .unwrap();
    assert_eq!(
        progress.get("at"),
        Some(&crate::local::branch::at_value(ancestor))
    );
    assert!(
        node.7
            .status_bound("operator", old, &node.0, binding.id, |code| code)
            .is_err()
    );
}

/// Whether the journal holds `grant`, as an approval in the active domain
/// needs.
fn registered(admission: &Admission<Node>, grant: Hash) -> bool {
    admission
        .update_journal(|_, journal| journal.usage(crate::local::journal::GrantId(grant)).is_ok())
        .unwrap()
}

/// The published head and the active domain.
fn published(admission: &Admission<Node>) -> (At, Net) {
    admission
        .update(|auth, node| (node.0.read(Select::Head).unwrap().at(), auth.active_net()))
        .unwrap()
}

/// The follower has checked a
/// split block that selection has not published yet. The miner's found
/// block, another child of the activation parent, loses to it. The miner's
/// selection publishes the new domain with its grants.
#[test]
fn mining_selection_publishes_the_new_domain() {
    let shared = TempTree::new();
    let (mut follower, split, old, new) = crossing(&shared.0);
    let [first, second] = [PAYOUT, [0x74; 32]].map(|payout| split_block(&shared.0, &split, payout));
    // Equal work: the least raw tip ID wins.
    let (won, lost) = if block_id(&first) < block_id(&second) {
        (first, second)
    } else {
        (second, first)
    };
    let winner = follower.node.0.stage(won).unwrap();
    assert_eq!(follower.at().fork, old.fork_id());
    let (launcher, _tree, admission) = follower.admission(old);
    assert!(!registered(&admission, [0x52; 32]));
    let payout = [0x73; 32];
    private::replace(
        launcher.config(),
        crate::local::miner::CONFIG,
        json!({"version":1,"payout":hex(payout),"isolated":true})
            .to_string()
            .as_bytes(),
    )
    .unwrap();
    let (miner, _halt) = crate::local::miner::start(
        &admission,
        crate::local::miner::MiningConfig {
            payout,
            grant: None,
            isolated: false,
        }
        .check(launcher.config())
        .unwrap(),
        std::num::NonZeroUsize::MIN,
        &[0; 32],
    )
    .unwrap();
    use crate::mining::host::{Mined, stage_found};
    assert_eq!(
        stage_found(miner.host(), &[], None, |_| Ok(Some(lost))),
        Ok(Mined::Stale)
    );
    let (head, active) = published(&admission);
    assert_eq!((head.block_id, head.fork), (winner, new.fork_id()));
    assert_eq!(active, new, "the miner's selection kept the old domain");
    assert!(
        registered(&admission, [0x52; 32]),
        "the new domain's approval has no journal grant"
    );
}

/// A relay excluded the
/// published split block. The batch's one reselection returns the head to
/// the activation parent, in the old domain, and registers its grants.
#[test]
fn dispute_replacement_publishes_the_old_domain() {
    let shared = TempTree::new();
    let (mut follower, split, old, new) = crossing(&shared.0);
    let parent = follower.at();
    let activated = follower
        .node
        .0
        .stage(split_block(&shared.0, &split, PAYOUT))
        .unwrap();
    follower.node.0.follow([]).unwrap();
    assert_eq!(follower.at().block_id, activated);
    // As a start in the new domain leaves the node.
    let (_launcher, _tree, admission) = follower.admission(new);
    assert!(!registered(&admission, [0x51; 32]));
    admission
        .update(|_, node| node.0.fixture_exclude(activated))
        .unwrap()
        .unwrap();
    crate::local::item_disputes::test_release(&admission);
    let (head, active) = published(&admission);
    assert_eq!(head, parent);
    assert_eq!(active, old, "the replacement kept the new domain");
    assert!(
        registered(&admission, [0x51; 32]),
        "the old domain's approval has no journal grant"
    );
}

/// The worker's selection
/// publishes the split block while the new domain's grants cannot be
/// registered. The switch retires the old-domain job but stops no worker:
/// once the error clears, a new-domain `node/sync` job runs.
#[test]
fn failed_registration_keeps_the_follow_worker() {
    use crate::local::follow::{Session, Worker};

    let shared = TempTree::new();
    let (mut follower, split, old, new) = crossing(&shared.0);
    let block = split_block(&shared.0, &split, PAYOUT);
    let activated = block_id(&block);
    let parent = follower.at();
    let mut claimed = follower.owners();
    claimed.append(&block);
    let hello = replay_domain(
        parent,
        follower.genesis(),
        nacre_p2p::DataProtocol::Origin,
        std::slice::from_ref(&split),
    )
    .unwrap();
    follower.node.17.start("operator", old, JOB).unwrap();
    follower
        .node
        .16
        .test_source(hello.clone(), Claimed::KEY, hello.clone());
    let (launcher, _tree, admission) = follower.admission(old);
    // A first round checks the split block while a relay holds the
    // checkpoint, so its selection waits for the worker.
    admission.update(|_, node| node.21.test_hold(true)).unwrap();
    assert_eq!(
        follow_round(&admission, &launcher, hello.clone(), &mut claimed),
        Ok(true)
    );
    assert_eq!(published(&admission).0, parent);
    // A transient failure: the wallet session approvals cannot be read.
    let policy = launcher.data_path().join("sessions/policy.json");
    let approved = fs::read(&policy).unwrap();
    fs::write(&policy, b"{").unwrap();
    admission
        .update(|_, node| node.21.test_hold(false))
        .unwrap();
    let session = Session::open(launcher.data_path(), hello).unwrap();
    let worker = Worker::start(&admission, Some(Ok(session))).unwrap();
    let started = std::time::Instant::now();
    let wait = |what: &str| {
        assert!(
            started.elapsed() < std::time::Duration::from_secs(60),
            "{what}"
        );
        std::thread::sleep(std::time::Duration::from_millis(50));
    };
    loop {
        let (head, retired) = admission
            .update(|_, node| {
                let head = node.0.read(Select::Head).unwrap().at();
                let job = node.17.status("operator", old, JOB, head).unwrap();
                (head, text(&job, "state").as_deref() == Some("failed"))
            })
            .unwrap();
        if head.block_id == activated && retired {
            break;
        }
        wait("the worker never published the split block");
    }
    assert_eq!(published(&admission).1, new);
    assert!(!registered(&admission, [0x52; 32]));
    fs::write(&policy, approved).unwrap();
    const NEXT: Hash = [0x7a; 32];
    admission
        .update(|_, node| node.17.start("operator", new, NEXT))
        .unwrap()
        .unwrap();
    loop {
        let state = admission
            .update(|_, node| {
                let head = node.0.read(Select::Head).unwrap().at();
                text(
                    &node.17.status("operator", new, NEXT, head).unwrap(),
                    "state",
                )
            })
            .unwrap();
        if state.as_deref() != Some("queued") {
            assert_eq!(state.as_deref(), Some("running"));
            break;
        }
        assert!(!worker.finished(), "the follow worker exited");
        wait("the new job stayed queued");
    }
    assert!(!worker.finished());
    worker.stop();
}

/// A restart at the missing
/// rules stop finds the paused job and no usable peer. The worker keeps
/// the saved reason and exits instead of polling for peers.
#[test]
fn missing_rules_restart_keeps_the_saved_reason() {
    use crate::local::follow::{Session, Worker};

    let shared = TempTree::new();
    let mut boundary = Boundary::new(&shared.0, FIXTURE_ACTIVATION - 1);
    let at = boundary.at();
    let net = Net::new(at.network, at.fork).unwrap();
    let hello =
        checked_domain(at, boundary.genesis(), nacre_p2p::DataProtocol::Origin, &[]).unwrap();
    assert_eq!(boundary.node.check_writable(), Err(Code::Unsupported));
    // The worker before the restart saved the stop.
    boundary.node.17.start("operator", net, JOB).unwrap();
    let path = boundary.launcher.data_path().join("follow/job.json");
    let mut saved: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    saved["state"] = json!("paused");
    saved["error"] = json!("unsupported");
    fs::write(&path, saved.to_string()).unwrap();
    boundary.node.17.load(net).unwrap();
    assert!(boundary.node.16.usable().is_empty());
    let (launcher, _tree, admission) = boundary.admission(net);
    let session = Session::open(launcher.data_path(), hello).unwrap();
    let worker = Worker::start(&admission, Some(Ok(session))).unwrap();
    let started = std::time::Instant::now();
    let job = || {
        admission
            .update(|_, node| node.17.status("operator", net, JOB, at).unwrap())
            .unwrap()
    };
    while !worker.finished() {
        let job = job();
        assert_eq!(
            text(&job, "error").as_deref(),
            Some("unsupported"),
            "the restarted worker cleared the saved reason: {job:?}"
        );
        assert!(
            started.elapsed() < std::time::Duration::from_secs(60),
            "the worker kept polling for peers: {job:?}"
        );
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    worker.stop();
    let job = job();
    assert_eq!(
        (text(&job, "state"), text(&job, "error")),
        (Some("paused".into()), Some("unsupported".into()))
    );
    let saved: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    assert_eq!(
        (&saved["state"], &saved["error"]),
        (&json!("paused"), &json!("unsupported"))
    );
}
