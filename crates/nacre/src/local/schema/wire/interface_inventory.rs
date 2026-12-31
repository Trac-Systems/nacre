//! The exam/plan row, ExamPlan, N item positions on both policies and
//! the human-only compact filing action (13:52–70,300–335,445–480,680–692).
//!
//! Requests and results go through the same row codec that the HTTP, MCP
//! and CLI bindings use. The inventory checks read the exported document.

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use nacre_codec::{Encode, VarU64};
use nacre_rules::outcome::{Family, FamilyClass, Plan, Registry};

use super::{PLAN_FAMILIES_MAX, PLAN_MAX};
use crate::local::{codec::OperationCodec, manifest::schema::Code};

const AT: &str = r#"{"network":5526606,"fork":0,"height":"750","block_id":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}"#;
const DEADLINE: &str = r#"{"anchor":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","start":"744","trial":"0","seal":"745","draw_height":"748","first":"751","last":"761"}"#;
const RULES: &str = "1111111111111111111111111111111111111111111111111111111111111111";
const POOL: &str = "2222222222222222222222222222222222222222222222222222222222222222";
const DRAW: &str = "3333333333333333333333333333333333333333333333333333333333333333";

fn request(operation: &str, body: &str) -> Result<(), Code> {
    OperationCodec::new(operation)?
        .decode_request(body.as_bytes())
        .map(|_| ())
}

fn exam_plan(enabled: bool, plan: Option<&[u8]>, rows: &str, draw: Option<&str>) -> String {
    let plan = plan.map_or("null".to_owned(), |raw| {
        format!("\"{}\"", URL_SAFE_NO_PAD.encode(raw))
    });
    let draw = draw.map_or("null".to_owned(), |id| format!("\"{id}\""));
    format!(
        r#"{{"at":{AT},"deadline":{DEADLINE},"rules":"{RULES}","pool":"{POOL}","enabled":{enabled},"plan":{plan},"rows":{rows},"draw":{draw}}}"#
    )
}

fn result(operation: &str, data: &str) -> Result<(), Code> {
    OperationCodec::new(operation)?
        .decode_response(format!(r#"{{"ok":true,"data":{data}}}"#).as_bytes())
        .map(|_| ())
}

fn roster(enabled: impl Fn(u64) -> bool) -> Registry {
    Registry::new(
        Registry::launch()
            .families()
            .iter()
            .map(|&family| Family {
                enabled: enabled(family.id),
                ..family
            })
            .collect(),
    )
    .unwrap()
}

/// Plan 2 framed by hand: version, scale, minimal count, levels.
fn plan_bytes(scale: u32, levels: &[u8]) -> Vec<u8> {
    let mut raw = vec![2, 0];
    raw.extend(scale.to_le_bytes());
    VarU64(levels.len() as u64).encode(&mut raw);
    raw.extend(levels);
    raw
}

#[test]
fn exam_plan_request_is_select_and_u64_start() {
    let plan = |body: &str| request("exam/plan", body);
    for source in [
        r#"{"head":true}"#,
        r#"{"height":"20"}"#,
        &format!(r#"{{"at":{AT}}}"#),
    ] {
        assert_eq!(
            plan(&format!(r#"{{"source":{source},"start":"744"}}"#)),
            Ok(())
        );
    }
    // N: canonical decimal strings through u64::MAX, nothing else.
    for start in ["0", "4294967296", "18446744073709551615"] {
        assert_eq!(
            plan(&format!(
                r#"{{"source":{{"head":true}},"start":"{start}"}}"#
            )),
            Ok(()),
            "{start}"
        );
    }
    for start in [
        r#""18446744073709551616""#,
        r#""0744""#,
        r#""-1""#,
        "744",
        r#""""#,
    ] {
        assert_eq!(
            plan(&format!(r#"{{"source":{{"head":true}},"start":{start}}}"#)),
            Err(Code::InvalidArgument),
            "{start}"
        );
    }
    assert_eq!(
        plan(r#"{"source":{"head":true}}"#),
        Err(Code::InvalidArgument)
    );
    assert_eq!(plan(r#"{"start":"744"}"#), Err(Code::InvalidArgument));
    assert_eq!(
        plan(r#"{"source":{"head":true},"start":"744","draw_height":"748"}"#),
        Err(Code::InvalidArgument)
    );
}

#[test]
fn policy_zero_plan_is_disabled_null_and_1544_rows() {
    // The prepared record: no Plan bytes, the 1,544 stored rows, and a draw
    // only after release.
    assert_eq!(
        result("exam/plan", &exam_plan(false, None, r#""1544""#, None)),
        Ok(())
    );
    assert_eq!(
        result(
            "exam/plan",
            &exam_plan(false, None, r#""1544""#, Some(DRAW))
        ),
        Ok(())
    );
    // Closed shape: rows is N, plan and draw are present even when null.
    assert_eq!(
        result("exam/plan", &exam_plan(false, None, "1544", None)),
        Err(Code::InvalidArgument)
    );
    let complete = exam_plan(false, None, r#""1544""#, None);
    for field in [",\"draw\":null", ",\"plan\":null"] {
        assert_eq!(
            result("exam/plan", &complete.replacen(field, "", 1)),
            Err(Code::InvalidArgument),
            "{field}"
        );
    }
    assert_eq!(
        result(
            "exam/plan",
            &format!("{},\"extra\":true}}", &complete[..complete.len() - 1])
        ),
        Err(Code::InvalidArgument)
    );
}

#[test]
fn active_plan_carries_levels_even_at_zero_scale() {
    let registry = roster(|id| id != 7);
    let mut levels = vec![0; 32];
    levels[3] = 2;
    levels[7] = 5; // a disabled entry keeps its level
    let zero = Plan::new(&registry, 0, levels.clone()).unwrap();
    let raw = zero.encode_to_vec();
    assert_eq!(raw, plan_bytes(0, &levels));
    assert_eq!(raw.len(), Plan::wire_bytes(&registry));
    assert_eq!(raw.len(), 39);
    assert_eq!(zero.schedule(&registry).unwrap().rows(), 1544);
    assert_eq!(
        result("exam/plan", &exam_plan(true, Some(&raw), r#""1544""#, None)),
        Ok(())
    );

    let scaled = Plan::new(&roster(|_| true), 2, vec![0; 32]).unwrap();
    let rows = scaled.schedule(&roster(|_| true)).unwrap().rows();
    assert_eq!(rows, 2664);
    assert_eq!(
        result(
            "exam/plan",
            &exam_plan(true, Some(&scaled.encode_to_vec()), r#""2664""#, Some(DRAW))
        ),
        Ok(())
    );

    // Plan framing: version, scale powers, level range, count and length.
    let reject = |raw: &[u8]| result("exam/plan", &exam_plan(true, Some(raw), r#""1544""#, None));
    let mut bad_version = raw.clone();
    bad_version[0] = 1;
    let mut level_eight = raw.clone();
    *level_eight.last_mut().unwrap() = 8;
    let mut level_seven = raw.clone();
    *level_seven.last_mut().unwrap() = 7;
    assert_eq!(reject(&level_seven), Ok(()));
    let long_count = [&raw[..6], &[0xa0, 0x00], &raw[7..]].concat();
    for (name, bad) in [
        ("version", bad_version),
        ("level 8", level_eight),
        ("scale 3", plan_bytes(3, &levels)),
        ("scale 16384", plan_bytes(16384, &levels)),
        ("31 levels", plan_bytes(0, &levels[..31])),
        ("trailing byte", [&raw[..], &[0]].concat()),
        ("missing level", raw[..raw.len() - 1].to_vec()),
        ("overlong count", long_count),
    ] {
        assert_eq!(reject(&bad), Err(Code::InvalidArgument), "{name}");
    }
    for scale in [1, 2, 4096, 8192] {
        assert_eq!(reject(&plan_bytes(scale, &levels)), Ok(()), "{scale}");
    }
    // Draw 200143 at the largest roster: Plan 87363 = 6 + b(87354) + 87354.
    assert_eq!((PLAN_FAMILIES_MAX, PLAN_MAX), (87354, 87363));
    assert_eq!(PLAN_MAX, 200143 - nacre_codec::exam::DRAW_BYTES);
    let below = plan_bytes(8192, &vec![0; PLAN_FAMILIES_MAX - 1]);
    assert_eq!((below.len(), reject(&below)), (PLAN_MAX - 1, Ok(())));
    let largest = plan_bytes(8192, &vec![0; PLAN_FAMILIES_MAX]);
    assert_eq!(largest.len(), PLAN_MAX);
    assert_eq!(reject(&largest), Ok(()));
    let over = plan_bytes(8192, &vec![0; PLAN_FAMILIES_MAX + 1]);
    assert_eq!(over.len(), PLAN_MAX + 1);
    // One byte past the owner limit is refused before any decoding.
    assert_eq!(reject(&over), Err(Code::TooLarge));
}

#[test]
fn item_proof_positions_are_u64_strings() {
    let proof = |comparison: &str, position: &str| {
        request(
            "chain/item-proof",
            &format!(r#"{{"at":{AT},"comparison":{comparison},"position":{position}}}"#),
        )
    };
    for position in [
        "0",
        "1543",
        "65535",
        "4294967295",
        "4294967296",
        "18446744073709551615",
    ] {
        assert_eq!(
            proof(r#""1""#, &format!("\"{position}\"")),
            Ok(()),
            "{position}"
        );
        assert_eq!(
            proof(&format!("\"{position}\""), r#""0""#),
            Ok(()),
            "{position}"
        );
    }
    // The U spelling of older readers is refused on both modes.
    for position in ["5", "4294967296", r#""18446744073709551616""#, r#""01""#] {
        assert_eq!(
            proof(r#""1""#, position),
            Err(Code::InvalidArgument),
            "{position}"
        );
    }
}

/// Action 55 under policy 1: Filing 1 with a v1 ListProof of `siblings`.
fn compact(siblings: u8) -> Vec<u8> {
    let mut raw = vec![55, 1, 0];
    raw.extend([0xb1; 32]);
    raw.extend([0xe5; 32]);
    raw.extend([1, 0]);
    raw.extend(7u64.to_le_bytes());
    raw.extend(2104u64.to_le_bytes());
    raw.push(siblings);
    raw.extend(std::iter::repeat_n(0x51, 32 * usize::from(siblings)));
    raw
}

/// The policy-0 ItemDispute 2 of a kind-0 row with an empty path.
fn legacy() -> Vec<u8> {
    let mut raw = vec![55, 2, 0];
    raw.extend([0xb1; 32]);
    raw.extend(1u64.to_le_bytes());
    raw.extend(9u16.to_le_bytes());
    raw.push(0);
    raw.extend(9u32.to_le_bytes());
    for _ in 0..2 {
        raw.extend(0u64.to_le_bytes());
        raw.push(0);
    }
    raw.extend([1, 0]);
    raw.extend(9u64.to_le_bytes());
    raw.extend(1544u64.to_le_bytes());
    raw.push(0);
    raw
}

fn submit() -> String {
    let hash = "44".repeat(32);
    format!(
        r#"{{"at":{AT},"sender":"{hash}","lane":0,"nonce":"0","max_base_fee":"1","tip":"0","unit_limit":"500000","valid_until":"751","sponsor":null,"payer_proof":null,"memo":"","budget":{{"account":"{hash}","key_id":0,"fee_cap":"1","spend_cap":"0","expiry":"752","requests":1}}}}"#
    )
}

fn dispute(action: &[u8]) -> Result<(), Code> {
    request(
        "chain/dispute",
        &format!(
            r#"{{"submit":{},"action":"{}"}}"#,
            submit(),
            URL_SAFE_NO_PAD.encode(action)
        ),
    )
}

#[test]
fn compact_filing_frames_both_versions_and_bounds_siblings() {
    assert_eq!(compact(0).len(), 1 + 85);
    assert_eq!(compact(64).len(), 1 + 2133);
    for siblings in [0, 1, 12, 63, 64] {
        assert_eq!(dispute(&compact(siblings)), Ok(()), "{siblings}");
    }
    assert_eq!(dispute(&legacy()), Ok(()));
    // 65 siblings: 85 + 32 × 65 > 2133, refused at the list bound.
    assert_eq!(dispute(&compact(65)), Err(Code::TooLarge));

    let mut wrong_path = compact(12);
    wrong_path[67] = 2; // ListProof version
    let mut wrong_filing = compact(12);
    wrong_filing[1] = 3;
    for (name, bad) in [
        ("path version", wrong_path),
        ("filing version", wrong_filing),
        ("trailing byte", [&compact(12)[..], &[0]].concat()),
        (
            "missing sibling byte",
            compact(12)[..compact(12).len() - 1].to_vec(),
        ),
        ("missing path", compact(0)[..67].to_vec()),
    ] {
        assert_eq!(dispute(&bad), Err(Code::InvalidArgument), "{name}");
    }

    // The compact action stays sole and tagged: no other row carries it and
    // a batch cannot hide it among session actions.
    let action = URL_SAFE_NO_PAD.encode(compact(12));
    assert_eq!(
        request(
            "exam/post",
            &format!(
                r#"{{"submit":{},"action":"{action}","disclose":true}}"#,
                submit()
            )
        ),
        Err(Code::InvalidArgument)
    );
    let send = URL_SAFE_NO_PAD.encode([&[0u8][..], &[0; 80]].concat());
    let batch = |actions: &str| {
        request(
            "wallet/actions",
            &format!(r#"{{"submit":{},"actions":{actions}}}"#, submit()),
        )
    };
    assert_eq!(batch(&format!(r#"["{action}"]"#)), Ok(()));
    assert_eq!(
        batch(&format!(r#"["{send}","{action}"]"#)),
        Err(Code::InvalidArgument)
    );
}

fn inventory() -> serde_json::Value {
    let document: serde_json::Value =
        serde_json::from_str(&crate::local::bindings::inventory()).unwrap();
    assert_eq!(document["version"], 1);
    document
}

fn exported<'a>(
    document: &'a serde_json::Value,
    binding: &str,
    spelling: &str,
) -> &'a serde_json::Value {
    document["registries"][binding]["operations"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["spelling"] == spelling)
        .unwrap_or_else(|| panic!("{binding} exports {spelling}"))
}

#[test]
fn every_binding_exports_exam_plan_and_n_positions() {
    let document = inventory();
    assert_eq!(
        document["schemas"]["ExamPlan"],
        "{at:At,deadline:Deadline,rules:H,pool:H,enabled:B,plan:Wire<Plan>|null,rows:N,draw:H|null}"
    );
    for (binding, plan, view, proof, filing) in [
        (
            "cli",
            "nacre exam plan",
            "nacre exam view",
            "nacre chain item-proof",
            "nacre chain dispute",
        ),
        (
            "http",
            "/v1/exam/plan",
            "/v1/exam/view",
            "/v1/chain/item-proof",
            "/v1/chain/dispute",
        ),
        (
            "mcp",
            "nacre_exam_plan",
            "nacre_exam_view",
            "nacre_chain_item_proof",
            "nacre_chain_dispute",
        ),
    ] {
        let row = exported(&document, binding, plan);
        assert_eq!(row["name"], "exam/plan");
        assert_eq!(row["role"], "R");
        assert_eq!(row["result"], "ExamPlan");
        assert_eq!(row["job"], false);
        assert_eq!(row["money_sensitive"], false);
        assert_eq!(row["guard_error"], serde_json::Value::Null);
        assert_eq!(row["handler_registered"], true);
        let fields: Vec<_> = row["input"]["fields"]
            .as_array()
            .unwrap()
            .iter()
            .map(|field| {
                (
                    field["name"].as_str().unwrap(),
                    field["schema"].as_str().unwrap(),
                    field["required"].as_bool().unwrap(),
                    field.get("cli_flag").and_then(|flag| flag.as_str()),
                )
            })
            .collect();
        let cli = |flag| (binding == "cli").then_some(flag);
        assert_eq!(
            fields,
            [
                ("source", "Select", true, cli("--source")),
                ("start", "N", true, cli("--start")),
            ]
        );
        // Manifest order: exam/plan follows exam/view in every binding.
        let rows = document["registries"][binding]["operations"]
            .as_array()
            .unwrap();
        let index = |spelling: &str| rows.iter().position(|row| row["spelling"] == spelling);
        assert_eq!(index(plan), index(view).map(|view| view + 1));

        let proof = exported(&document, binding, proof);
        assert_eq!(proof["handler_registered"], true);
        assert_eq!(proof["input"]["fields"][2]["name"], "position");
        assert_eq!(proof["input"]["fields"][2]["schema"], "N");
        assert_eq!(proof["input"]["fields"][1]["schema"], "N");

        let filing = exported(&document, binding, filing);
        assert_eq!(filing["role"], "H");
        assert_eq!(filing["action_tag"], 55);
        assert_eq!(filing["human_guarded"], true);
        assert_eq!(
            filing["guard_error"],
            if binding == "cli" {
                serde_json::Value::Null
            } else {
                "human-action-required".into()
            }
        );
    }
}

#[test]
fn plan_owner_reads_the_actual_rules_encoding() {
    // Every valid Plan for a launch-sized roster frames locally, and the
    // local framing never accepts bytes the rules decoder refuses on that
    // roster except the registry-bound count and scale-one rule.
    let registry = Registry::new(
        (0..40)
            .map(|id| Family {
                id,
                generator: 1,
                class: if id == 3 {
                    FamilyClass::Retrieval
                } else {
                    FamilyClass::Short
                },
                enabled: id % 3 != 1,
            })
            .collect(),
    )
    .unwrap();
    for scale in [0, 2, 8, 8192] {
        let levels: Vec<u8> = (0..40).map(|id| (id % 8) as u8).collect();
        let plan = Plan::new(&registry, scale, levels).unwrap();
        let raw = plan.encode_to_vec();
        assert_eq!(Plan::decode_exact(&raw, &registry).unwrap(), plan);
        assert_eq!(
            result("exam/plan", &exam_plan(true, Some(&raw), r#""1544""#, None)),
            Ok(())
        );
    }
    // Scale one refuses an enabled positive level only with the roster.
    let mut levels = vec![0; 40];
    levels[0] = 1;
    let raw = plan_bytes(1, &levels);
    assert!(Plan::decode_exact(&raw, &registry).is_err());
    assert_eq!(
        result("exam/plan", &exam_plan(true, Some(&raw), r#""1544""#, None)),
        Ok(())
    );
}

#[test]
fn contributor_read_shapes_and_optional_tag_are_closed() {
    let payload = format!(r#"{{"id":"{DRAW}","bytes":"12","type":"EditPayload"}}"#);
    for optional in ["".into(), format!(r#","bounty":"{POOL}""#)] {
        assert_eq!(
            request(
                "work/commit-prepare",
                &format!(r#"{{"payload":{payload}{optional}}}"#)
            ),
            Ok(()),
        );
    }
    for bad in ["null", "true", r#""0""#] {
        assert_eq!(
            request(
                "work/commit-prepare",
                &format!(r#"{{"payload":{payload},"bounty":{bad}}}"#)
            ),
            Err(Code::InvalidArgument),
        );
    }
    assert_eq!(
        request(
            "bounty/status",
            &format!(r#"{{"id":"{POOL}","source":{{"head":true}}}}"#)
        ),
        Ok(())
    );
    assert_eq!(request("work/training-reports", r#"{"limit":1}"#), Ok(()));
    assert_eq!(
        request("work/training-reports", r#"{"limit":101}"#),
        Err(Code::InvalidArgument)
    );

    let row = format!(
        r#"{{"header":{{"from":{AT},"at":{AT},"from_rules":"{RULES}","rules":"{RULES}","from_model":"{POOL}","model":"{POOL}","next":null,"live":"0","blocks":"0","accepted":"0"}}}}"#
    );
    assert_eq!(
        result(
            "work/edit-activity",
            &format!(r#"{{"items":[{row}],"next_cursor":null}}"#)
        ),
        Ok(())
    );
    let row = row.replace(r#""next":null"#, r#""proof":"hidden""#);
    assert_eq!(
        result(
            "work/edit-activity",
            &format!(r#"{{"items":[{row}],"next_cursor":null}}"#)
        ),
        Err(Code::InvalidArgument)
    );
}
