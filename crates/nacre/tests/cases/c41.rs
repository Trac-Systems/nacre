use nacre_order::node::Check;
use serde_json::{Value, json};

use super::{
    Case, Key, Outcome,
    c22::{provision, publish_first},
    c30::{Call, check_owners},
    clients::{Binaries, Fixture},
    fixture::hash_text,
    foreground::{point, start},
    matrix::Clients,
};

const ITEM_PROOF: &str = "chain/item-proof";
const PLAN: &str = "exam/plan";
const PLAN_VIEW: &str = "exam/plan-view";
const OWNERS: &[&str] = &[ITEM_PROOF, PLAN, PLAN_VIEW];

pub(super) const CASES: &[Case] = &[Case {
    name: "checked_exam_plan",
    covers: &[
        Key::Operation(PLAN),
        Key::Operation(ITEM_PROOF),
        Key::Operation(PLAN_VIEW),
    ],
    run: checked_exam_plan,
}];

#[test]
#[ignore = "The interface coverage runner executes this case by default"]
fn checked_exam_plan_real_daemon() {
    let target = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("interface");
    let binaries = Binaries::build_in(&target);
    let mut fixture = Fixture::new(&binaries);
    match checked_exam_plan(&mut fixture, &super::inventory()) {
        Outcome::Passed => {}
        Outcome::BindSkipped => println!("Bind unavailable for c41/checked_exam_plan"),
        Outcome::Failed => panic!("c41/checked_exam_plan failed"),
    }
}

fn checked_exam_plan(fixture: &mut Fixture<'_>, inventory: &Value) -> Outcome {
    check_owners(inventory, OWNERS, true);
    let data = fixture.data();
    let genesis = provision(&data);
    let head = publish_first(&data, &genesis, Check::Sample);
    fixture.grants(&["chain/head", ITEM_PROOF, PLAN, PLAN_VIEW], OWNERS);
    let Some((_daemon, endpoints)) = start(fixture, head) else {
        return Outcome::BindSkipped;
    };
    let mut clients = Clients::new(fixture, endpoints, OWNERS);
    let at = point(head.network, head.height, head.block_id);
    let mut same = |operation, input: Value, status| {
        let http = clients.http(operation, &input, status);
        let exit = if status == 200 { 0 } else { 3 };
        assert_eq!(Call::new(operation, input.clone()).cli(fixture, exit), http);
        assert_eq!(clients.tool(operation, &input), http);
        http
    };

    let plan = same(PLAN, json!({"source":{"head":true},"start":"1"}), 200);
    assert_eq!(
        plan,
        json!({"ok":true,"data":{
            "at":at,"deadline":{"anchor":hash_text(genesis.hash()),"start":"1","trial":"0",
                "seal":"2","draw_height":"5","first":"8","last":"18"},
            "rules":hash_text(genesis.rules),"pool":hash_text(genesis.pool),
            "enabled":false,"plan":null,"rows":"1544","draw":null
        }})
    );
    for source in [json!({"height":"1"}), json!({"at":at})] {
        assert_eq!(same(PLAN, json!({"source":source,"start":"1"}), 200), plan);
    }
    // The plan view of the same start. Policy 0 has the header only.
    let rows = same(PLAN_VIEW, json!({"source":{"head":true},"start":"1"}), 200);
    let metric = |name: &str, value: &str, unit: &str| json!({"at":at,"name":name,"value":value,"unit":unit});
    assert_eq!(
        rows,
        json!({"ok":true,"data":{"items":[
            metric("plan/anchor", "0", "height"),
            metric("plan/start", "1", "height"),
            metric("plan/scale", "0", "scale"),
            metric("plan/rows", "1544", "rows"),
            metric("plan/families", "0", "families"),
            metric("plan/enabled", "0", "families"),
            metric("plan/next_update", "-1", "height"),
        ],"next_cursor":null}})
    );
    let absent = same(PLAN_VIEW, json!({"source":{"head":true},"start":"3"}), 404);
    assert_eq!(absent["error"]["code"], "not-found");
    let absent = same(PLAN, json!({"source":{"head":true},"start":"3"}), 404);
    assert_eq!(absent["error"]["code"], "not-found");
    let wrong = point(head.network, head.height, [0; 32]);
    let stale = same(PLAN, json!({"source":{"at":wrong},"start":"1"}), 409);
    assert_eq!(stale["error"]["code"], "wrong-branch");

    // This ordinary block has no rows. The large position reaches the owner
    // as a u64 and is refused by the checked branch read.
    let missing = same(
        ITEM_PROOF,
        json!({"at":at,"comparison":"1","position":"4294967296"}),
        404,
    );
    assert_eq!(missing["error"]["code"], "not-found");
    Outcome::Passed
}
