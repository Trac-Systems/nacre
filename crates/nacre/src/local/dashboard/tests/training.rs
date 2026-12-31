//! The files of a contributor loop, read and changed from the page.

use super::*;

const READS: &[&str] = &[
    "work/data-sources",
    "work/training-history",
    "work/training-status",
];
const ALL: &[&str] = &[
    "work/data-sources",
    "work/source-add",
    "work/source-decide",
    "work/training-control",
    "work/training-history",
    "work/training-status",
];
const ASSISTANT: Invoker<'static> = Invoker {
    principal: "assistant",
    client: Client::Mcp,
};

/// What the browser tools draw too (`tools/dashboard/training`).
const FILES: &[(&str, &str)] = &[
    (
        "status.json",
        include_str!("../../../../../../tools/dashboard/training/status.json"),
    ),
    (
        "history.jsonl",
        include_str!("../../../../../../tools/dashboard/training/history.jsonl"),
    ),
    (
        "sources.json",
        include_str!("../../../../../../tools/dashboard/training/sources.json"),
    ),
];

fn install(rig: &Rig) -> std::path::PathBuf {
    let folder = rig.tree.0.join("data/contributor");
    fs::create_dir(&folder).unwrap();
    for (name, text) in FILES {
        fs::write(folder.join(name), text).unwrap();
    }
    folder
}

fn consent_of(reply: &str) -> Option<String> {
    head_of(reply)
        .lines()
        .find_map(|line| line.strip_prefix("X-Nacre-Consent: "))
        .map(str::to_owned)
}

fn agreed(path: &str, session: &Browser, consent: &str, body: &str) -> String {
    browser(path, session, body).replace(
        "X-Nacre-CSRF:",
        &format!("X-Nacre-Consent: {consent}\r\nX-Nacre-CSRF:"),
    )
}

#[tokio::test]
async fn training_status_and_history_keep_a_duty_visible_during_training() {
    let rig = Rig::new(READS).await;
    let session = rig.sign_in_as(OPERATOR, READS).await;
    let folder = install(&rig);
    fs::write(
        folder.join("status.json"),
        br#"{"version":1,"state":"training","duty":{"phase":"filed","trial":{"last":12}}}"#,
    )
    .unwrap();
    let why = "Registration was detached. Checking the signed ID again.";
    fs::write(
        folder.join("history.jsonl"),
        format!(
            "{{\"cycle\":1,\"submitted\":true,\"burn\":5}}\n{}\n",
            json!({"cycle":1,"submitted":false,"outcome":"not-registered","why":why}),
        ),
    )
    .unwrap();
    let status = accepted(
        &rig.send(&browser("/v1/work/training-status", &session, "{}"))
            .await,
    );
    assert_eq!(status["loop"]["state"], "training");
    assert_eq!(status["loop"]["trial"]["last"], "12");
    assert_eq!(
        status["loop"]["paused_reason"],
        "Registration is unconfirmed. Checking the signed ID again."
    );
    let history = accepted(
        &rig.send(&browser("/v1/work/training-history", &session, "{}"))
            .await,
    );
    assert_eq!(history["items"].as_array().unwrap().len(), 1);
    assert_eq!(history["items"][0]["why"], why);
    assert_eq!(history["items"][0]["submitted"], false);
    assert_eq!(history["items"][0]["burn"], Value::Null);
}

/// A report that waits for approval shows before any attempt exists, only
/// to a page that may read it, and never with what set the fault off.
#[tokio::test]
async fn a_report_ready_for_review_shows_without_an_attempt() {
    const REPORTS: &str = "work/training-reports";
    let mut reads = [READS, &[REPORTS]].concat();
    reads.sort_unstable();
    let rig = Rig::new(&reads).await;
    let session = rig.sign_in_as(OPERATOR, &reads).await;
    let read = async |name: &str| {
        accepted(
            &rig.send(&browser(&format!("/v1/{name}"), &session, "{}"))
                .await,
        )
    };
    let folder = rig.tree.0.join("data/contributor");
    fs::create_dir(&folder).unwrap();
    assert_eq!(read(REPORTS).await["items"], json!([]));

    // The browser tools draw the same rows. They name another chain, so
    // this node repeats no state or amount from them.
    let kept = include_str!("../../../../../../tools/dashboard/training/reports.jsonl");
    fs::write(folder.join("reports.jsonl"), kept).unwrap();
    let foreign = read(REPORTS).await;
    let foreign = foreign["items"].as_array().unwrap();
    assert_eq!(foreign.len(), kept.lines().count());
    for row in foreign {
        assert_eq!(row["state"], "unverified");
        for name in ["posted", "outcome", "fees", "direct"] {
            assert_eq!(row[name], Value::Null, "{name}");
        }
    }

    let mut ready: Value = serde_json::from_str(kept.lines().last().unwrap()).unwrap();
    assert_eq!(ready["state"], "ready");
    ready["at"] = json!({"network": rig.at.network, "fork": rig.at.fork,
        "height": rig.at.height.to_string(),
        "block_id": blake3::Hash::from_bytes(rig.at.block_id).to_hex().to_string()});
    fs::write(folder.join("reports.jsonl"), format!("{ready}\n")).unwrap();
    assert_eq!(read(REPORTS).await["items"], json!([ready]));
    assert_eq!(read("work/training-history").await["items"], json!([]));

    let mut open = ready.clone();
    open["proof"] = json!("what set it off");
    fs::write(folder.join("reports.jsonl"), format!("{open}\n")).unwrap();
    let reply = rig
        .send(&browser(&format!("/v1/{REPORTS}"), &session, "{}"))
        .await;
    refused(&reply, 409, "unverified");
    assert!(!reply.contains("what set it off"));

    let other = rig.sign_in_as(OPERATOR, READS).await;
    let reply = rig
        .send(&browser(&format!("/v1/{REPORTS}"), &other, "{}"))
        .await;
    refused(&reply, 403, "permission-denied");
}

#[tokio::test]
async fn the_page_reads_what_the_loop_wrote() {
    let rig = Rig::new(READS).await;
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
    let empty = json!({"items": [], "next_cursor": null});
    assert_eq!(
        read("work/training-status", json!({})).await["loop"],
        Value::Null
    );
    assert_eq!(read("work/training-history", json!({})).await, empty);
    assert_eq!(read("work/data-sources", json!({})).await, empty);

    install(&rig);
    // The person's model list, as the node read it at start. Steering may
    // name one of the IDs with the contributor role.
    let models = crate::local::agent::Models::parse(
        br#"{"version":1,"endpoint":"https://models.example/v1/chat/completions",
            "models":[{"id":"example-model-a","roles":["interactive","contributor"]},
                      {"id":"example-model-c","roles":["interactive","teacher"]},
                      {"id":"example-model-b","roles":["contributor","teacher"]}]}"#,
    )
    .unwrap();
    rig.admission
        .update(|_, node| node.13.set_models(Some(models)))
        .unwrap();
    let status = read("work/training-status", json!({})).await;
    assert_eq!(status["loop"]["state"], "training");
    assert_eq!(status["control"]["run"], true);
    assert_eq!(
        status["models"],
        json!(["example-model-a", "example-model-b"])
    );

    // The fake node of the page tools gives these answers (`tools/dashboard/fake.mjs`).
    let mut answers = json!({
        "status": status,
        "history": read("work/training-history", json!({"limit": 100})).await["items"],
        "sources": read("work/data-sources", json!({"limit": 100})).await["items"],
    });
    let shown = answers["status"]["loop"].as_object_mut().unwrap();
    shown.insert("written".into(), "0".into());
    // The page shows no spending, so the kept answers have none either.
    shown.remove("spend");
    if let Ok(path) = std::env::var("NACRE_DASHBOARD_TRAINING") {
        let text = serde_json::to_string_pretty(&answers).unwrap();
        fs::write(path, format!("{text}\n")).unwrap();
    }
    let kept = include_str!("../../../../../../tools/dashboard/training/answers.json");
    assert_eq!(answers, serde_json::from_str::<Value>(kept).unwrap());

    // Both lists come in pages, and the newest attempt is the first.
    for (name, field) in [
        ("work/training-history", "time"),
        ("work/data-sources", "id"),
    ] {
        let all = read(name, json!({"limit": 100})).await;
        let all = all["items"].as_array().unwrap();
        assert!(all.len() > 3, "{name}");
        let mut seen = Vec::new();
        let mut body = json!({"limit": 3});
        loop {
            let page = read(name, body.clone()).await;
            seen.extend(page["items"].as_array().unwrap().iter().cloned());
            if page["next_cursor"].is_null() {
                break;
            }
            body["cursor"] = page["next_cursor"].clone();
        }
        assert_eq!(&seen, all);
        if field == "time" {
            assert!(all.is_sorted_by_key(|row| {
                std::cmp::Reverse(row["time"].as_str().unwrap().parse::<u64>().unwrap())
            }));
        }
    }
}

/// The page shows what the person approves before anything changes, and one
/// approval is worth one change.
#[tokio::test]
async fn decisions_take_the_two_steps_of_the_page() {
    let rig = Rig::new(ALL).await;
    let session = rig.sign_in_as(OPERATOR, ALL).await;
    let folder = install(&rig);
    let file = || -> Value {
        serde_json::from_slice(&fs::read(folder.join("sources.json")).unwrap()).unwrap()
    };
    let list = accepted(
        &rig.send(&browser("/v1/work/data-sources", &session, "{}"))
            .await,
    );
    let waiting = list["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["status"] == "pending")
        .unwrap()
        .clone();
    let before = file();

    let path = "/v1/work/source-decide";
    let body =
        json!({"id": waiting["id"], "digest": waiting["digest"], "approve": true}).to_string();
    let reply = rig.send(&browser(path, &session, &body)).await;
    refused(&reply, 403, "human-action-required");
    let consent = consent_of(&reply).expect("a consent for this decision");
    assert_eq!(file(), before, "the first step changes nothing");
    let other = body.replace("true", "false");
    refused(
        &rig.send(&agreed(path, &session, &consent, &other)).await,
        409,
        "stale-reference",
    );
    let reply = rig.send(&browser(path, &session, &body)).await;
    let consent = consent_of(&reply).expect("another consent");
    let request = agreed(path, &session, &consent, &body);
    assert_eq!(accepted(&rig.send(&request).await)["accepted"], true);
    refused(&rig.send(&request).await, 409, "stale-reference");
    let decided = file()["sources"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["id"] == waiting["id"])
        .unwrap()
        .clone();
    assert_eq!(decided["status"], "approved");
    assert_eq!(decided["decided_by"], "human");

    let path = "/v1/work/training-control";
    let body = json!({"run": false, "max_memory": "8000000000", "steering": "off"}).to_string();
    let reply = rig.send(&browser(path, &session, &body)).await;
    refused(&reply, 403, "human-action-required");
    assert!(!folder.join("control.json").exists());
    let consent = consent_of(&reply).unwrap();
    accepted(&rig.send(&agreed(path, &session, &consent, &body)).await);
    let control: Value =
        serde_json::from_slice(&fs::read(folder.join("control.json")).unwrap()).unwrap();
    assert_eq!(
        control,
        json!({"run": false, "max_memory_gb": 8.0, "steering": "off"})
    );

    // What cannot be done is refused before anyone is asked.
    let path = "/v1/work/source-add";
    let wrong = json!({"name": "Text", "url": "javascript:alert(1)", "revision": "1", "license": "mit",
                       "license_evidence_url": "https://example.org/license"});
    let reply = rig.send(&browser(path, &session, &wrong.to_string())).await;
    refused(&reply, 400, "invalid-argument");
    assert_eq!(consent_of(&reply), None);
}

/// An agent can ask, but a person decides.
#[tokio::test]
async fn an_agent_cannot_approve_a_source() {
    let rig = Rig::new(ALL).await;
    let grant = |principal: &str, client: &str| {
        json!({"principal":principal,"client":client,"network":rig.at.network,"fork":rig.at.fork,
               "operations":ALL})
    };
    let policy =
        json!({"version":1,"grants":[grant("assistant", "mcp"), grant("operator", "dashboard")]});
    rig.admission
        .replace_grant_policy(policy.to_string().as_bytes())
        .unwrap();
    let folder = install(&rig);
    let before = fs::read(folder.join("sources.json")).unwrap();
    let handle = rig.attach(ASSISTANT, ALL);
    let bearer = |path: &str, body: &Value| {
        post(
            path,
            &format!("Authorization: Bearer {handle}\r\n"),
            &body.to_string(),
        )
    };
    let digest = "ab".repeat(32);
    for (path, body) in [
        (
            "/v1/work/source-decide",
            json!({"id": "starter-notes", "digest": digest, "approve": true}),
        ),
        (
            "/v1/work/training-control",
            json!({"run": true, "steering": "auto"}),
        ),
    ] {
        let reply = rig.send(&bearer(path, &body)).await;
        refused(&reply, 403, "human-action-required");
        assert_eq!(consent_of(&reply), None);
    }
    assert_eq!(fs::read(folder.join("sources.json")).unwrap(), before);
    assert!(!folder.join("control.json").exists());
}

/// While the loop writes the list, a decision waits and the node goes on
/// answering. It is refused only when the loop does not finish.
#[tokio::test]
async fn a_decision_waits_while_the_loop_writes() {
    let rig = Rig::new(ALL).await;
    let session = rig.sign_in_as(OPERATOR, ALL).await;
    let folder = install(&rig);
    let lock = folder.join("sources.json.lock");
    let list = accepted(
        &rig.send(&browser("/v1/work/data-sources", &session, "{}"))
            .await,
    );
    let row = list["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["status"] == "pending")
        .unwrap();
    let path = "/v1/work/source-decide";
    let body = json!({"id": row["id"], "digest": row["digest"], "approve": true}).to_string();
    let consent = async || {
        let reply = rig.send(&browser(path, &session, &body)).await;
        consent_of(&reply).expect("a consent")
    };

    let first = agreed(path, &session, &consent().await, &body);
    fs::write(&lock, r#"{"pid":1,"at":1,"by":"loop"}"#).unwrap();
    let began = std::time::Instant::now();
    let read = browser("/v1/work/training-status", &session, "{}");
    let (reply, answered) = tokio::join!(rig.send(&first), async {
        accepted(&rig.send(&read).await);
        began.elapsed()
    });
    refused(&reply, 409, "busy");
    let waited = began.elapsed();
    assert!(waited >= std::time::Duration::from_secs(5), "{waited:?}");
    assert!(answered < waited, "{answered:?} of {waited:?}");

    fs::remove_file(&lock).unwrap();
    let second = agreed(path, &session, &consent().await, &body);
    fs::write(&lock, r#"{"pid":1,"at":1,"by":"loop"}"#).unwrap();
    let (reply, ()) = tokio::join!(rig.send(&second), async {
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        fs::remove_file(&lock).unwrap();
    });
    assert_eq!(accepted(&reply)["accepted"], true);
    assert!(!lock.exists());
}
