use std::time::Duration;

use super::*;
use crate::local::safety_reads::tests::{COMMIT, REPORTER, install};

const READS: &[&str] = &[
    "chain/block",
    "chain/head",
    "chat/complete",
    "jobs/read",
    "jobs/status",
    "model/selection",
    "model/skipped",
    "node/status",
    "safety/findings",
    "safety/payments",
    "safety/status",
];

async fn fixture() -> Rig {
    let rig = Rig::new(READS).await;
    rig.admission.update(|_, node| install(node)).unwrap();
    rig
}

#[tokio::test]
async fn dashboard_reads_settled_findings_payments_and_release_choices() {
    let rig = fixture().await;
    let session = rig.sign_in_as(OPERATOR, READS).await;
    let read = async |name, body: Value| {
        accepted(
            &rig.send(&browser(
                &format!("/v1/{name}"),
                &session,
                &body.to_string(),
            ))
            .await,
        )
    };
    let commit = blake3::Hash::from_bytes(COMMIT).to_hex().to_string();

    let status = read("safety/status", json!({"source":{"head":true}})).await;
    assert_eq!(status["at"]["height"], "3");
    assert_eq!(status["tests"], "1");
    assert_eq!(status["passed"], "0");
    assert_eq!(status["open_since"], "3");
    assert_eq!(status["open_tests"], "1");
    assert_eq!(status["fund"], "0");
    assert_eq!(status["waiting"], "1");
    assert_eq!(status["waiting_amount"], "1000000");

    let findings = read("safety/findings", json!({"commit":commit, "limit":1})).await;
    let finding = &findings["items"][0];
    assert_eq!(finding["at"]["height"], "3");
    assert_eq!(finding["commit"], commit);
    assert_eq!(finding["ordinal"], "0");
    assert_eq!(finding["state"], "open");
    assert_eq!(finding["behavior"], "credential-disclosure");
    assert_eq!(finding["seized"], "0");
    assert_eq!(findings["next_cursor"], Value::Null);

    let payments = read("safety/payments", json!({"limit":1, "commit":commit})).await;
    assert_eq!(payments["items"][0]["kind"], "finder-top-up");
    assert_eq!(payments["items"][0]["state"], "queued");
    assert_eq!(payments["items"][0]["place"], "1");
    assert_eq!(payments["items"][0]["sequence"], "0");
    assert_eq!(payments["items"][0]["amount"], "1000000");
    assert_eq!(payments["next_cursor"], Value::Null);
    let no_match = read("safety/payments", json!({"commit":"aa".repeat(32)})).await;
    assert_eq!(no_match["items"], json!([]));
    let skipped = read("model/skipped", json!({"limit":1})).await;
    assert_eq!(skipped["items"][0]["from"], "1");
    assert_eq!(skipped["items"][0]["to"], "3");
    assert_eq!(skipped["items"][0]["found"], "3");
    assert_eq!(skipped["items"][0]["filing"], finding["filing"]);
    assert_eq!(skipped["items"][0]["open"], true);
    assert_eq!(skipped["next_cursor"], Value::Null);

    let stable = read("model/selection", json!({})).await;
    assert_eq!(stable["selection"]["status"], "stable");
    assert_eq!(stable["selection"]["age"], "3");
    let latest = read("model/selection", json!({"source":{"latest":true}})).await;
    assert_eq!(latest["selection"]["status"], "latest");
    assert_eq!(latest["selection"]["age"], "0");
    assert!(
        latest["selection"]["warning"]
            .as_str()
            .unwrap()
            .contains("excludes this height")
    );
    let historical = read("model/selection", json!({"source":{"height":"0"}})).await;
    assert_eq!(historical["selection"]["status"], "historical");
    assert_eq!(
        historical["selection"]["release"],
        stable["selection"]["release"]
    );
    assert_eq!(historical["checked"], status["at"]);
}

#[tokio::test]
#[ignore = "waits for a browser script"]
async fn hold_safety_reads_for_a_browser() {
    let path = std::env::var("NACRE_DASHBOARD_LINK").expect("link file");
    let rig = fixture().await;
    let tokens = rig
        .admission
        .update(|_, node| {
            node.15
                .script_generation("</think>Ready.", nacre_scorer::Reason::Length)
        })
        .unwrap();
    let chat = crate::local::chat::Chat::start_worker(&rig.admission).unwrap();
    let served = serve_node(&rig, async |launcher, _| {
        let ticket = launcher.dashboard_ticket().await.unwrap();
        fs::write(
            &path,
            json!({
                "url":ticket["url"],
                "tokens":tokens,
                "account":blake3::Hash::from_bytes(REPORTER).to_hex().to_string()
            })
            .to_string(),
        )
        .unwrap();
        let stop = format!("{path}.stop");
        for _ in 0..600 {
            if fs::exists(&stop).unwrap() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await;
    chat.abort();
    let _ = chat.await;
    assert!(served.is_some(), "loopback listener required");
}
