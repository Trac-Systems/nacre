use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use nacre_codec::{Encode, HashContext, Hasher, VarU64};
use nacre_order::node::Check;
use serde_json::{Value, json};

use super::{
    Case, Key, Outcome,
    c22::{provision, publish_first},
    c30::{Call, check_owners},
    clients::Fixture,
    fixture::hash_text,
    foreground::{point, start},
    matrix::Clients,
};

const CHAT: &str = "chat/complete";
const DISPUTE: &str = "chain/dispute-review";
const ESTIMATE: &str = "wallet/estimate-fee";
const EXPORT: &str = "model/export";
const PREVIEW: &str = "model/slices-preview";
const REVIEW: &str = "wallet/review-ownership";
const SPONSOR: &str = "wallet/sponsor-estimate";
const VERIFY: &str = "verify/export-file";
const OWNERS: &[&str] = &[
    DISPUTE, CHAT, EXPORT, PREVIEW, VERIFY, ESTIMATE, REVIEW, SPONSOR,
];

pub(super) const CASES: &[Case] = &[Case {
    name: "checked_foreground_owners",
    covers: &[
        Key::Operation(DISPUTE),
        Key::Operation(CHAT),
        Key::Operation(EXPORT),
        Key::Operation(PREVIEW),
        Key::Operation(VERIFY),
        Key::Operation(ESTIMATE),
        Key::Operation(REVIEW),
        Key::Operation(SPONSOR),
    ],
    run: checked_foreground_owners,
}];

fn checked_foreground_owners(fixture: &mut Fixture<'_>, inventory: &Value) -> Outcome {
    check_owners(inventory, OWNERS, true);
    let data = fixture.data();
    let genesis = provision(&data);
    let head = publish_first(&data, &genesis, Check::Sample);
    let scope = [
        DISPUTE,
        CHAT,
        "jobs/page",
        "jobs/status",
        EXPORT,
        PREVIEW,
        VERIFY,
        ESTIMATE,
        REVIEW,
        SPONSOR,
    ];
    let mut cli = scope.to_vec();
    cli.push("chain/head");
    fixture.grants(&cli, &scope);
    let Some((_node, endpoints)) = start(fixture, head) else {
        return Outcome::BindSkipped;
    };
    let mut clients = Clients::new(fixture, endpoints, &scope);

    // An export preview can inspect the checked model without an approved output root.
    let mut hasher = Hasher::new(HashContext::ApiObject);
    hasher.update(&VarU64(8).encode_to_vec());
    hasher.update(b"Settings");
    let export = json!({
        "source":{"head":true},"codec":"safetensors",
        "settings":{"id":hash_text(hasher.finalize()),"bytes":"0","type":"Settings"},
        "slice":URL_SAFE_NO_PAD.encode(nacre_export::Slice::Full.encode_to_vec()),
        "score":false,"path":"model"
    });
    let [http, cli, mcp] = clients.job_pages(
        PREVIEW,
        &["--export", &export.to_string()],
        json!({"export":export}),
    );
    assert_eq!(cli, http);
    assert_eq!(mcp, http);
    assert!(
        http.iter()
            .any(|metric| metric["name"] == "export.weight-memory")
    );

    // All clients reach the owner with a scoped grant and receive the same refusal.
    let absent = hash_text([0; 32]);
    let tx = json!({"type":"Tx","id":absent,"bytes":"1"});
    let stale = point(head.network, head.height, [0; 32]);
    let cases = [
        (
            CHAT,
            json!({"chat":{"source":{"latest":true},"messages":[{"role":"user","content":"fixture"}],"tools":[],"mode":"AA","max_tokens":0}}),
            400,
            "invalid-argument",
        ),
        (DISPUTE, json!({"at":stale,"tx":tx}), 409, "stale-reference"),
        (EXPORT, json!({"export":export}), 403, "permission-denied"),
        (
            VERIFY,
            json!({"index":{"type":"ExportIndex","id":absent,"bytes":"1"},"path":"model/weights.safetensors"}),
            403,
            "permission-denied",
        ),
        (ESTIMATE, json!({"tx":tx}), 404, "not-found"),
        (
            REVIEW,
            json!({"at":stale,"signed":"AA"}),
            409,
            "stale-reference",
        ),
        (SPONSOR, json!({"tx":tx}), 404, "not-found"),
    ];
    for (operation, input, status, code) in cases {
        let call = Call::new(operation, input.clone());
        let http = clients.http(operation, &input, status);
        assert_eq!(http["ok"], false, "{operation}: {http}");
        assert_eq!(http["error"]["code"], code, "{operation}: {http}");
        assert_eq!(call.cli(fixture, 3), http, "{operation}");
        assert_eq!(clients.tool(operation, &input), http, "{operation}");
    }
    Outcome::Passed
}
