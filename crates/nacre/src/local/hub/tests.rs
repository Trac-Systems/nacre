use serde_json::json;

use super::*;
use crate::local::{
    admit::Effect,
    journal::{AttemptId, EffectId},
    manifest::{OPERATIONS, Role},
};

fn subject(principal: &str, client: Client) -> Subject {
    Subject {
        principal: principal.into(),
        client,
        net: Net::new(7, 42).unwrap(),
    }
}

fn row(principal: &str, client: &str, consent: u8, permissions: &[&str]) -> serde_json::Value {
    json!({"principal":principal,"client":client,"network":7,"fork":42,
        "consent":blake3::Hash::from_bytes([consent; 32]).to_hex().to_string(),
        "permissions":permissions,"requests":2,"fees":5,"spend":6,
        "assets":[{"asset":blake3::Hash::from_bytes([9; 32]).to_hex().to_string(),"limit":7}],
        "expiry":20})
}

fn file(rows: &[serde_json::Value]) -> Vec<u8> {
    json!({"version":1,"consents":rows})
        .to_string()
        .into_bytes()
}

fn work() -> Attempt {
    Attempt::Work {
        id: AttemptId([1; 32]),
        effect: EffectId([2; 32]),
        kind: Effect::Work,
    }
}

fn operation(name: &str) -> &'static Operation {
    OPERATIONS.iter().find(|row| row.name == name).unwrap()
}

#[test]
fn p2p_table_names_sorted_scoped_effects() {
    assert!(P2P_OPERATIONS.is_sorted_by(|left, right| left < right));
    for name in P2P_OPERATIONS {
        let row = operation(name);
        assert!(
            !matches!(row.role, Role::R | Role::H),
            "{name} is not a scoped effect"
        );
    }
}

#[test]
fn rows_bind_the_exact_subject_and_its_permissions() {
    let bytes = file(&[
        row("agent", "mcp", 1, &["money", "p2p"]),
        row("agent", "cli", 1, &["localhost"]),
    ]);
    let mcp = parse(&bytes, &subject("agent", Client::Mcp))
        .unwrap()
        .unwrap();
    let cli = parse(&bytes, &subject("agent", Client::Cli))
        .unwrap()
        .unwrap();
    // One consent ID gives both of the principal's clients one counter.
    assert_eq!(mcp.grant, cli.grant);
    assert_eq!(mcp.id, [1; 32]);
    assert!(
        parse(&bytes, &subject("other", Client::Mcp))
            .unwrap()
            .is_none()
    );
    let other_net = Subject {
        net: Net::new(7, 43).unwrap(),
        ..subject("agent", Client::Mcp)
    };
    assert!(parse(&bytes, &other_net).unwrap().is_none());
    let other = parse(
        &file(&[row("other", "mcp", 1, &["money"])]),
        &subject("other", Client::Mcp),
    )
    .unwrap()
    .unwrap();
    assert_ne!(
        other.grant, mcp.grant,
        "the counter belongs to the principal"
    );

    let send = operation("wallet/send");
    let build = operation("work/build");
    let status = operation("node/status");
    mcp.permit(send, work()).unwrap();
    mcp.permit(build, work()).unwrap();
    assert_eq!(cli.permit(send, work()), Err(Code::PermissionDenied));
    assert_eq!(cli.permit(build, work()), Err(Code::PermissionDenied));
    cli.permit(status, Attempt::Read).unwrap();
    cli.permit(send, Attempt::Read).unwrap();
    let money_only = parse(
        &file(&[row("agent", "mcp", 1, &["money"])]),
        &subject("agent", Client::Mcp),
    )
    .unwrap()
    .unwrap();
    assert_eq!(money_only.permit(send, work()), Err(Code::PermissionDenied));
    money_only.permit(build, work()).unwrap();
    assert_eq!(
        money_only.permit_network("node/sync"),
        Err(Code::PermissionDenied)
    );
    assert_eq!(money_only.permit_loopback(), Err(Code::PermissionDenied));
    cli.permit_loopback().unwrap();

    let caps = mcp.caps(WorkHeight::new(19)).unwrap();
    assert_eq!(caps.requests, 2);
    assert_eq!(caps.amounts.fees, BaseAmount::new(5));
    assert_eq!(caps.amounts.spend, BaseAmount::new(6));
    let asset = AssetId::new([9; 32]).unwrap();
    assert_eq!(caps.amounts.asset(asset).units(), 7);
    assert_eq!(mcp.caps(WorkHeight::new(20)), Err(Code::Expired));
}

#[test]
fn invalid_host_records_refuse_every_subject() {
    let agent = subject("agent", Client::Mcp);
    let mut unsorted = row("agent", "mcp", 1, &[]);
    unsorted["permissions"] = json!(["p2p", "money"]);
    let mut unknown = row("agent", "mcp", 1, &[]);
    unknown["permissions"] = json!(["files"]);
    let mut duplicate_permission = row("agent", "mcp", 1, &[]);
    duplicate_permission["permissions"] = json!(["money", "money"]);
    let mut native_asset = row("agent", "mcp", 1, &[]);
    native_asset["assets"] =
        json!([{"asset":blake3::Hash::from_bytes([0; 32]).to_hex().to_string(),"limit":1}]);
    let mut expired = row("agent", "mcp", 1, &[]);
    expired["expiry"] = json!(0);
    let mut extra = row("agent", "mcp", 1, &[]);
    extra["operations"] = json!([]);
    let mut short_id = row("agent", "mcp", 1, &[]);
    short_id["consent"] = json!("00");
    for bytes in [
        file(&[unsorted]),
        file(&[unknown]),
        file(&[duplicate_permission]),
        file(&[native_asset]),
        file(&[expired]),
        file(&[extra]),
        file(&[short_id]),
        file(&[row("agent", "mcp", 1, &[]), row("agent", "mcp", 2, &[])]),
        // Another subject's bad row refuses this subject too.
        file(&[row("agent", "mcp", 1, &[]), row("x", "browser", 1, &[])]),
        json!({"version":2,"consents":[]}).to_string().into_bytes(),
        b"{".to_vec(),
    ] {
        assert_eq!(parse(&bytes, &agent), Err(Code::Internal));
    }
}

#[test]
fn agenthub_manifest_declares_every_host_permission() {
    let manifest: serde_json::Value =
        serde_json::from_str(include_str!("../../../../../agenthub.json")).unwrap();
    let permissions = &manifest["permissions"];
    let mut declared: Vec<String> = serde_json::from_value(permissions["network"].clone()).unwrap();
    if permissions["money"] == true {
        declared.push(MONEY.into());
    }
    declared.sort();
    assert_eq!(declared, [LOCALHOST, MONEY, P2P]);
}
