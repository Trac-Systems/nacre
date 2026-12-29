// A contributor prepares, signs and files a commitment
// against a running node.

use std::{
    thread,
    time::{Duration, Instant},
};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use nacre_codec::{Encode, Hash, HashContext, h};
use serde_json::{Value, json};

use super::{
    Case, Key, Outcome,
    c22::{bind_denied, foreground, provision},
    clients::Fixture,
    fixture::{atomic_write, copy_node_catalog},
};

// The same support module as c35, kept private to each card's file.
#[path = "../support/trainhost.rs"]
#[allow(
    dead_code,
    clippy::duplicate_mod,
    reason = "This card files a new commitment and keeps its own copy of the fixture"
)]
mod trainhost;

pub(super) const CASES: &[Case] = &[Case {
    name: "prepared_commitment",
    covers: &[Key::Operation("work/commit-prepare")],
    run: prepared_commitment,
}];

#[test]
#[ignore = "The interface coverage runner executes this case by default"]
fn prepared_commitment_real_daemon() {
    let binaries = std::env::var_os("CARGO_TARGET_DIR")
        .map_or_else(super::Binaries::build, |target| {
            super::Binaries::build_in(std::path::Path::new(&target))
        });
    let mut fixture = Fixture::new(&binaries);
    let status = prepared_commitment(&mut fixture, &Value::Null);
    assert!(!matches!(status, Outcome::Failed));
    if matches!(status, Outcome::BindSkipped) {
        println!("Local listener bind denied for the prepared commitment");
    }
}

/// The isolated test signer uses the genesis key for the fixture's author
/// and signs exactly the returned core.
fn sign(prepared: &Value, author: Hash) -> (Value, String, Hash) {
    use nacre_crypto::{HybridSecretKey, Net, SigningPurpose};
    use nacre_ledger::{
        AuthRule, AuthorityContent, AuthorityPolicy, Proof, Signer, SigningContext,
    };

    assert_eq!(prepared["author"], trainhost::hex(author));
    let (key, rule) = [(1, 2), (3, 4)]
        .into_iter()
        .map(|(first, second)| {
            let key = HybridSecretKey::from_seeds(&[first; 32], &[second; 32]).unwrap();
            let rule = AuthRule::Single(Box::new(key.public_key().unwrap()));
            (key, rule)
        })
        .find(|(_, rule)| h(HashContext::Account, &rule.encode_to_vec()) == author)
        .expect("a genesis fixture key for the prepared author");
    let core = URL_SAFE_NO_PAD
        .decode(prepared["core"].as_str().unwrap())
        .unwrap();
    let net = Net::new(
        prepared["at"]["network"].as_u64().unwrap() as u32,
        prepared["at"]["fork"].as_u64().unwrap() as u32,
    )
    .unwrap();
    let purpose = SigningPurpose::CommitSign;
    let signing = SigningContext::from_core(net, purpose, purpose.signer_role(), &core).unwrap();
    let authority = AuthorityContent {
        signer: Signer::Master,
        initial: prepared["initial"].as_bool().unwrap().then(|| rule.clone()),
        proof: Proof::new(vec![key.sign(signing.message()).unwrap()]).unwrap(),
    };
    let mut tail = authority.to_nbe(AuthorityPolicy::default().caps).unwrap();
    false.encode(&mut tail);
    let signed = [core.as_slice(), &tail].concat();
    let id = h(HashContext::Commit, &signed);
    (
        json!({"type":"Commitment","id":trainhost::hex(id),"bytes":signed.len().to_string()}),
        URL_SAFE_NO_PAD.encode(&tail),
        id,
    )
}

fn prepared_commitment(fixture: &mut Fixture<'_>, _: &Value) -> Outcome {
    let data = fixture.data();
    let genesis = provision(&data);
    copy_node_catalog(&data);
    let principal = "fixture-operator";
    let traces = trainhost::archive(genesis.hash());
    let terms = trainhost::write(&data, traces, principal, genesis.network.id());
    let operations = [
        "jobs/status",
        "node/status",
        "work/build",
        "work/commit",
        "work/commit-prepare",
    ];
    let grants: Vec<_> = ["cli", "mcp"]
        .map(|client| {
            json!({
                "client":client,"principal":principal,"network":genesis.network.id(),"fork":0,
                "operations":operations,
            })
        })
        .into();
    atomic_write(
        &fixture.config().join("grants.json"),
        &json!({"version":1,"grants":grants})
            .to_string()
            .into_bytes(),
    )
    .unwrap();

    let (mut child, started) = foreground(fixture, &[]);
    if bind_denied(&started) {
        assert_eq!(child.0.wait().unwrap().code(), Some(3));
        return Outcome::BindSkipped;
    }
    assert_eq!(started["ok"], true, "{started}");
    let agent = trainhost::agent(terms.work_account).to_string();
    let built = fixture.cli_json(&["work", "build", "--agent", &agent], 0);
    let job = built["data"]["job_id"].as_str().unwrap().to_owned();
    let status = fixture.cli_json(&["jobs", "status", "--job-id", &job], 0);
    assert_eq!(status["data"]["state"], "complete", "{status}");

    // The CLI and MCP name the same operation. The later preparation
    // replaces the earlier one.
    let payload = terms.payload.to_string();
    let cli = fixture.cli_json(&["work", "commit-prepare", "--payload", &payload], 0);
    assert_eq!(cli["data"]["at"]["height"], "0", "{cli}");
    let mut mcp = fixture.mcp();
    let reply = fixture
        .reviewed_tool(&mut mcp, "work/commit-prepare", &json!({"payload":terms.payload}).to_string())
        .unwrap();
    let prepared = reply["structuredContent"].clone();
    assert_eq!(prepared["ok"], true, "{prepared}");
    assert!(
        reply["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("isolated signer"),
        "{reply}"
    );
    let prepared = &prepared["data"];
    assert_ne!(prepared["prepared"], cli["data"]["prepared"]);
    assert_eq!(prepared["register_by"], prepared["deadline"]["seal"]);

    let (commit, authority, id) = sign(prepared, terms.account);
    let filed = fixture.cli_json(
        &[
            "work",
            "commit",
            "--commit",
            &commit.to_string(),
            "--budget",
            &terms.commit["budget"].to_string(),
            "--prepared",
            prepared["prepared"].as_str().unwrap(),
            "--authority",
            &authority,
        ],
        0,
    );
    assert_eq!(filed["data"]["id"], trainhost::hex(id), "{filed}");
    assert_eq!(filed["data"]["register_by"], prepared["register_by"]);
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let status = fixture.cli_json(&["node", "status"], 0);
        if status["data"]["head"]["height"] == "1" {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "the prepared commitment was never published"
        );
        thread::sleep(Duration::from_millis(100));
    }
    mcp.close();
    child.0.kill().unwrap();
    child.0.wait().unwrap();
    Outcome::Passed
}
