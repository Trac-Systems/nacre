use nacre_order::TrialHeights;
use nacre_rules::admission::Registration;
use nacre_store::{Point, Release};
use serde_json::{Value as Json, json};

use super::*;

fn release(height: u64, block: u8, model: u8) -> Release {
    Release::new(
        u32::from_le_bytes(*b"NT1\0"),
        0,
        [block; 32],
        Point {
            height,
            model: [model; 32],
        },
    )
    .unwrap()
}

fn projected(status: &ParentStatus) -> Json {
    let codec = OperationCodec::new("work/parent-status").unwrap();
    serde_json::from_slice(&codec.encode_result(&parent_value(status)).unwrap()).unwrap()
}

#[test]
fn uvw_risk() {
    let id = |byte: u8| [byte; 32];
    let status = |start, expected| ParentStatus {
        at: release(17, 17, 2),
        pinned: 6,
        registered_at: release(start, start as u8, 2),
        registration: Registration {
            id: id(start as u8),
            core_id: id(6),
            author: id(start as u8),
            payer: id(4),
            hidden: id(5),
            expected,
            start,
            landing: start + 17,
            height: start,
            fee: 1_100,
            uses: 1,
        },
        deadline: Trial {
            heights: TrialHeights {
                r: 0,
                a: start,
                j: 0,
                c: start + 1,
                s: start + 4,
                f: start + 7,
                b: start + 17,
            },
            anchor: id(start as u8 - 1),
        },
        attempt: TrainingResult::Live,
        accepted: None,
        due: expected.map(|_| start + 16),
        observed: None,
    };
    let u = status(1, None);
    let v = status(2, Some(id(8)));
    let w = status(3, Some(id(9)));
    let burns = GroupBurn::from_registrations([&u, &v, &u, &w]).unwrap();
    assert_eq!(
        (burns.registered, burns.possible, burns.live),
        (3300, 3300, 3)
    );
    let mut links = BTreeMap::from([(id(1), None), (id(2), Some(id(1))), (id(3), Some(id(2)))]);
    let mut statuses = BTreeMap::from([(id(1), u), (id(2), v), (id(3), w)]);
    let reply = |at, links: &_, statuses: &_| {
        let codec = OperationCodec::new("work/predicted-risk").unwrap();
        let value = group_value(at, links, statuses, true, None, 17).unwrap();
        let wire = codec.encode_result(&value).unwrap();
        serde_json::from_slice::<Json>(&wire).unwrap()["data"].clone()
    };
    let waiting = reply(u.at.into(), &links, &statuses);
    assert_eq!(waiting["coverage_complete"], true);
    assert_eq!(waiting["attempts"][1]["status"]["link"], "waiting");
    links.insert(id(3), Some(id(99)));
    let incomplete = reply(u.at.into(), &links, &statuses);
    assert_eq!(incomplete["coverage_complete"], false);
    assert_eq!(incomplete["possible_burn"], "3300");
    links.insert(id(3), Some(id(2)));
    statuses.insert(
        id(1),
        ParentStatus {
            attempt: TrainingResult::Forfeited,
            ..u
        },
    );
    for (block, model, link, mismatch) in [
        (18, 8, "matched", "0"),
        (28, 2, "parent-result", "1100"),
        (38, 8, "matched", "0"),
    ] {
        let due = release(18, block, model);
        statuses.insert(
            id(2),
            ParentStatus {
                at: due,
                observed: Some(due),
                ..v
            },
        );
        let report = reply(due.into(), &links, &statuses);
        assert_eq!(report["attempts"][1]["status"]["link"], link);
        assert_eq!(report["attempts"][2]["status"]["link"], "waiting");
        assert_eq!(report["registered_burn"], "3300");
        assert_eq!(report["possible_burn"], "1100");
        assert_eq!(report["mismatched_burn"], mismatch);
    }
}

#[test]
fn signed_parent_fields_keep_the_burn_and_attempt_separate_from_the_pin() {
    let paid = 1_100;
    let due = release(18, 18, 8);
    let status = ParentStatus {
        at: release(19, 19, 9),
        pinned: 6,
        registered_at: release(2, 2, 2),
        registration: Registration {
            id: [7; 32],
            core_id: [6; 32],
            author: [3; 32],
            payer: [4; 32],
            hidden: [5; 32],
            expected: Some([8; 32]),
            start: 2,
            landing: 19,
            height: 2,
            fee: paid,
            uses: 1,
        },
        deadline: Trial {
            heights: TrialHeights {
                r: 0,
                a: 2,
                j: 0,
                c: 3,
                s: 6,
                f: 9,
                b: 19,
            },
            anchor: [1; 32],
        },
        attempt: TrainingResult::Landed,
        accepted: None,
        due: Some(18),
        observed: Some(due),
    };
    let id = |byte: u8| format!("{byte:02x}").repeat(32);
    let at = |height, block| json!({"network":due.network.id(),"fork":0,"height":height,"block_id":id(block)});
    let landed = projected(&status);
    assert_eq!(
        landed,
        json!({"ok":true,"data":{
            "at":at("19",19),"commit":id(7),
            "deadline":{"anchor":id(1),"start":"2","trial":"0","seal":"3","draw_height":"6","first":"9","last":"19"},
            "author":id(3),"payer":id(4),"burn":"1100","registered":"2",
            "expected":id(8),"due":"18","observed":at("18",18),"actual":id(8),
            "link":"matched","attempt":"landed","occupied":false,
        }})
    );

    let waiting = projected(&ParentStatus {
        at: release(17, 17, 2),
        attempt: TrainingResult::Live,
        observed: None,
        ..status
    });
    let idle = release(18, 28, 2);
    let mismatch = projected(&ParentStatus {
        at: idle,
        attempt: TrainingResult::Live,
        observed: Some(idle),
        ..status
    });
    let substituted = projected(&ParentStatus {
        at: release(18, 38, 8),
        attempt: TrainingResult::Live,
        observed: Some(release(18, 38, 8)),
        ..status
    });
    let forfeited = projected(&ParentStatus {
        attempt: TrainingResult::Forfeited,
        observed: Some(idle),
        ..status
    });
    let cancelled = projected(&ParentStatus {
        attempt: TrainingResult::Cancelled,
        observed: None,
        ..status
    });
    for (reply, link, attempt, occupied, observed, actual) in [
        (waiting, "waiting", "live", true, Json::Null, Json::Null),
        (
            mismatch,
            "parent-result",
            "live",
            true,
            at("18", 28),
            json!(id(2)),
        ),
        (
            substituted,
            "matched",
            "live",
            true,
            at("18", 38),
            json!(id(8)),
        ),
        (
            forfeited,
            "parent-result",
            "forfeited",
            false,
            at("18", 28),
            json!(id(2)),
        ),
        (
            cancelled,
            "cancelled",
            "cancelled",
            false,
            Json::Null,
            Json::Null,
        ),
    ] {
        let data = &reply["data"];
        assert_eq!(data["burn"], "1100");
        assert_eq!(data["author"], id(3));
        assert_eq!(data["payer"], id(4));
        assert_eq!(data["expected"], id(8));
        assert_eq!(data["due"], "18");
        assert_eq!(data["link"], link);
        assert_eq!(data["attempt"], attempt);
        assert_eq!(data["occupied"], occupied);
        assert_eq!(data["observed"], observed);
        assert_eq!(data["actual"], actual);
    }
}
