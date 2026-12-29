use super::*;
use crate::local::{codec::OperationCodec, manifest::OPERATIONS, registry};

fn row(name: &str) -> &'static Operation {
    OperationCodec::new(name).unwrap().operation()
}

fn refusal(raw: &[u8]) -> (Code, &'static str) {
    let failure = parse(raw).expect_err(std::str::from_utf8(raw).unwrap());
    let (_, code, message, _) = failure.details();
    (code, message)
}

#[test]
fn every_eligible_read_is_a_plain_read_with_an_owner() {
    for name in ELIGIBLE {
        let row = row(name);
        assert_eq!(row.name, *name);
        assert!(row.plain_read(), "{name}");
        assert!(!row.money_sensitive && !row.role.human_guarded(), "{name}");
        assert!(registry::has_owner(name), "{name}");
    }
    let defaults: Vec<_> = OPERATIONS
        .iter()
        .filter(|row| row.unattended_read())
        .map(|row| row.name)
        .collect();
    assert_eq!(defaults, ["chain/head", "model/info", "model/versions"]);
    assert_eq!(
        AgentReads::default().names().collect::<Vec<_>>(),
        ["chain/head", "model/info", "model/versions"]
    );
}

#[test]
fn the_default_list_allows_only_the_three_public_reads() {
    let reads = AgentReads::default();
    for row in OPERATIONS {
        assert_eq!(reads.allows(row), row.unattended_read(), "{}", row.name);
    }
    assert_eq!(parse(br#"{"version":1,"reads":[]}"#).unwrap(), reads);
}

#[test]
fn listed_reads_cover_their_own_rows_only() {
    let reads = parse(br#"{"version":1,"reads":["node/status","work/mining-status"]}"#).unwrap();
    let allowed: Vec<_> = OPERATIONS
        .iter()
        .filter(|row| reads.allows(row))
        .map(|row| row.name)
        .collect();
    assert_eq!(
        allowed,
        [
            "node/status",
            "chain/head",
            "model/info",
            "model/versions",
            "work/mining-status"
        ]
    );
    // The same Status reply under another name, and the neighbouring
    // mining reads, need their own entries.
    for name in ["node/start-info", "work/mining-templates", "node/principal"] {
        assert!(!reads.allows(row(name)), "{name}");
    }
    assert_eq!(
        reads.text(),
        "Agent reads without approval: chain/head, model/info, model/versions, node/status, \
         work/mining-status."
    );
}

#[test]
fn the_whole_eligible_set_can_be_listed() {
    let raw = serde_json::json!({"version":1,"reads":ELIGIBLE}).to_string();
    let reads = parse(raw.as_bytes()).unwrap();
    assert_eq!(reads.names().collect::<Vec<_>>(), ELIGIBLE);
    for row in OPERATIONS {
        assert_eq!(
            reads.allows(row),
            ELIGIBLE.contains(&row.name),
            "{}",
            row.name
        );
    }
}

#[test]
fn an_unknown_or_ineligible_entry_is_refused() {
    let message = "The agent read allowlist names an operation that agents cannot read without \
                   approval.";
    for name in [
        "node/start-info",
        "node/principal",
        "chain/tx",
        "chain/block",
        "chain/receipts",
        "wallet/balance",
        "wallet/history",
        "wallet/safety",
        "wallet/send",
        "jobs/status",
        "model/verify",
        "node/stop",
        "nacre_node_status",
        "node/",
        "node/*",
        "NODE/STATUS",
        "",
    ] {
        let raw = serde_json::json!({"version":1,"reads":["node/status", name]}).to_string();
        assert_eq!(
            refusal(raw.as_bytes()),
            (Code::InvalidArgument, message),
            "{name}"
        );
    }
    let failure = ineligible();
    let (_, _, _, hint) = failure.details();
    assert!(hint.contains("node/status, node/peers"), "{hint}");
}

#[test]
fn a_malformed_file_is_refused() {
    let message = "The agent read allowlist is invalid.";
    for raw in [
        &br#"{"version":2,"reads":["node/status"]}"#[..],
        br#"{"reads":["node/status"]}"#,
        br#"{"version":1}"#,
        br#"{"version":1,"reads":"node/status"}"#,
        br#"{"version":1,"reads":[1]}"#,
        br#"{"version":1,"reads":["node/status","node/status"]}"#,
        br#"{"version":1,"reads":["chain/head","chain/head"]}"#,
        br#"{"version":1,"reads":[],"extra":true}"#,
        br#"{"version":1,"reads":[],"reads":["node/status"]}"#,
        b"[]",
        b"",
    ] {
        assert_eq!(
            refusal(raw),
            (Code::InvalidArgument, message),
            "{}",
            String::from_utf8_lossy(raw)
        );
    }
}

#[test]
fn the_file_is_read_from_the_config_root() {
    let dir = crate::local::fixture_daemon::fixture::TempTree::new();
    let config = dir.0.join("config");
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&config)
            .unwrap();
    }
    #[cfg(windows)]
    {
        use nacre_host::windows::files::{Directory, Name};
        Directory::open(&dir.0)
            .unwrap()
            .create_private_child(&Name::native(config.file_name().unwrap()).unwrap())
            .unwrap();
    }
    let config = Root::test_approved(&config);
    assert_eq!(read(&config).unwrap(), None);
    private::replace(&config, CONFIG, br#"{"version":1,"reads":["node/logs"]}"#).unwrap();
    let reads = read(&config).unwrap().unwrap();
    assert!(reads.allows(row("node/logs")) && !reads.allows(row("node/status")));
    private::replace(&config, CONFIG, br#"{"version":1,"reads":["wallet/send"]}"#).unwrap();
    let failure = read(&config).unwrap_err();
    assert_eq!(failure.details().1, Code::InvalidArgument);
}
