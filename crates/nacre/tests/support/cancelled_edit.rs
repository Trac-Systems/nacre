//! Bounded checked cancellation fixture for the daemon outcomes bindings.

use std::path::Path;

use nacre_codec::{Decode, Encode, HashContext, h};
use nacre_crypto::Net;
use nacre_order::{
    Rejection,
    node::{BlockInput, Coordinator, Select},
};
use nacre_replay::{Stage, parse_hash};
use nacre_rules::{Genesis, ParameterTable};
use serde_json::json;
use tokio::io::AsyncBufReadExt as _;

use super::{Admission, Hosting, Journal, Launcher, Listeners, Root, RootKind, event, fixture};
use crate::local::outcomes::Outcomes;

pub(super) fn serve(root: &Path, principal: &'static str) {
    let path = root.join("data");
    let config = Root::test_approved(&root.join("account/.nacre"));
    let launcher = Launcher::from_config(&config, &path).unwrap();
    let data = launcher.root(RootKind::Data).unwrap();
    let traces = fixture::traces();
    let origin = traces.file(Stage::Genesis);
    let genesis =
        Genesis::decode_exact(origin.get("Genesis", &origin.tip()).unwrap().wire()).unwrap();
    let opening = traces.block(Stage::MainOne, 1).unwrap();
    let proposal = [0x6d; 32];
    let mut wire = vec![1, 0];
    genesis.network.id().encode(&mut wire);
    0u32.encode(&mut wire);
    2u64.encode(&mut wire);
    proposal.encode(&mut wire);
    0u32.encode(&mut wire);
    let split = Rejection {
        activation: 2,
        parent: opening.id,
        proposal,
        digest: h(HashContext::ForkId, &wire),
        artifact: None,
    };
    // Fixture replay puts the transition immediately after the enrollment.
    // The production coordinator requires a checked governance lock.
    let mut chain = Coordinator::fixture(
        &path.join("cancelled-fixture"),
        &genesis,
        &ParameterTable::private_tiny(),
        |key: nacre_exam::ObjectKey, _| {
            Ok(traces
                .get(Stage::Genesis, key.kind.name(), &key.id)
                .ok()
                .map(|record| record.wire().to_vec()))
        },
        vec![split],
    )
    .unwrap();
    let raw = |kind, id| {
        traces
            .get(Stage::MainOne, kind, &id)
            .unwrap()
            .wire()
            .to_vec()
    };
    let parent = chain
        .stage(BlockInput {
            header: raw("BlockHeader", opening.id),
            body: raw("BlockBody", opening.body),
            payloads: Default::default(),
        })
        .unwrap();
    assert_eq!(parent, opening.id);
    let transition = chain.stage_fixture_payment(parent, [5; 32]).unwrap();
    let child = chain.stage_fixture_payment(transition, [5; 32]).unwrap();
    chain.follow([]).unwrap();
    let checked = chain.read(Select::Head).unwrap();
    let at = checked.at();
    assert_eq!(at.block_id, child);
    assert_ne!(at.fork, 0);
    let improvement = &traces.block(Stage::MainOne, 18).unwrap().summary["improvement"];
    let commit = parse_hash(improvement["admitted"][0].as_str().unwrap()).unwrap();
    let account = checked
        .registration(commit, &mut 1)
        .unwrap()
        .registration
        .author;
    let net = Net::new(at.network, at.fork).unwrap();
    let owner = Outcomes::new(
        chain,
        |_| Ok(128),
        move |who, domain, candidate| Ok(who == principal && domain == net && candidate == account),
    )
    .unwrap();
    let admission = std::sync::Arc::new(Admission::new(
        launcher.start_auth(net).unwrap(),
        Journal::open(data).unwrap(),
        owner,
        Hosting::Standalone,
    ));
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            let listeners = Listeners::bind(0, data, &path, &path).await.unwrap();
            let limit = listeners.connection_limit(None).unwrap();
            event(json!({
                "tcp":listeners.tcp_addr().to_string(),"network":at.network,"fork":at.fork,
                "height":at.height,"block_id":fixture::hash_text(at.block_id),
                "account":fixture::hash_text(account),"commit":fixture::hash_text(commit)
            }));
            let (stop, shutdown) = tokio::sync::watch::channel(false);
            let serve = listeners.serve_host(limit, admission, shutdown);
            let (result, ()) = tokio::join!(serve, async {
                let mut input = tokio::io::BufReader::new(tokio::io::stdin()).lines();
                while input.next_line().await.unwrap().is_some() {}
                stop.send(true).unwrap();
            });
            result.unwrap();
        });
}
