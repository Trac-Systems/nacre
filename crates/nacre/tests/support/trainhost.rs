use std::{fs, path::Path, sync::OnceLock};

use nacre_codec::{Decode, Encode, Hash, Reader};
use nacre_replay::{Stage, Traces, parse_hash};
use nacre_rules::trials::RevealCore;
use serde_json::{Value, json};

pub(super) struct TrainingFixture {
    pub(super) commitment: Hash,
    pub(super) account: Hash,
    pub(super) work_account: Hash,
    pub(super) payload: Value,
    pub(super) commit: Value,
    pub(super) reveal: Value,
}

pub(super) fn archive(genesis: Hash) -> &'static Traces {
    static TRACES: OnceLock<Traces> = OnceLock::new();
    TRACES.get_or_init(|| {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        Traces::load_archived(root, genesis).unwrap()
    })
}

pub(super) fn write(
    data: &Path,
    traces: &Traces,
    principal: &str,
    network: u32,
) -> TrainingFixture {
    let source = traces.file(Stage::MainOne);
    let opening = source.records().find(|row| row.kind() == "Reveal").unwrap();
    let core = RevealCore::decode(&mut Reader::new(opening.wire())).unwrap();
    let commit = source.get("Commitment", &core.commit).unwrap();
    let payload = source.get("EditPayload", &core.payload).unwrap();
    let rebase = nacre_edit::EditPayload::decode(payload.wire(), &nacre_edit::Limits::default())
        .unwrap()
        .rebase;
    let landed = &traces.block(Stage::MainOne, 18).unwrap().summary["improvement"];
    let hash = |field: &str| parse_hash(landed[field].as_str().unwrap()).unwrap();
    let delay = source.get("DelayProof", &hash("delay")).unwrap();
    let mut proof = Vec::new();
    core.context.anchor.encode(&mut proof);
    core.context.start.encode(&mut proof);
    core.context.trial.encode(&mut proof);
    5u64.encode(&mut proof);
    hash("draw_block").encode(&mut proof);
    hash("seed").encode(&mut proof);
    proof.extend_from_slice(delay.wire());
    let dir = data.join("training");
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut fs::DirBuilder::new(), 0o700)
        .create(&dir)
        .unwrap();
    // A private child of the approved data root.
    #[cfg(windows)]
    nacre_host::windows::files::Directory::open(data)
        .unwrap()
        .create_private_child(&nacre_host::windows::files::Name::text("training").unwrap())
        .unwrap();
    let work_account = blake3::derive_key("nacre/local/job-principal/v1", principal.as_bytes());
    let json_file = |name: &str, value: Value| {
        write_private(&dir.join(name), &serde_json::to_vec(&value).unwrap());
    };
    let grant = [9u8; 32];
    json_file(
        "policy.json",
        json!({
            "version":1,"payout":core.author,"grants":[{
                "principal":principal,"network":network,"fork":0,"account":core.author,
                "work":vec![8;32],"filing":grant,"requests":20,"expiry":25,
                "fees":0,"device_millis":30000,"opening_millis":5000,"build_payload":core.payload
            }]
        }),
    );
    let name = |prefix, id: Hash, suffix| format!("{prefix}-{}.{suffix}", hex(id));
    json_file(
        &name("commit", core.commit, "json"),
        json!({
            "principal":principal,"grant":grant,"start":1,"fee":0,
            "payload":core.payload,"payload_bytes":core.length,"opening_millis":5000
        }),
    );
    let opening_id = opening.id();
    json_file(
        &name("reveal", opening_id, "json"),
        json!({
            "principal":principal,"grant":grant,"work":100_000_000,"scratch":20_000_000,
            "device_millis":5000,"review":{
                "commit":core.commit,"opening":opening_id,"author":core.author,
                "seed":hash("seed"),"view":hash("view"),"draw":core.draw,"input":hash("draw_block"),
                "payload":core.payload,"length":core.length,"signed_length":opening.wire().len(),
                "signals":core.signals,"landing":18,"expected":null,"rebase":rebase
            }
        }),
    );
    for (prefix, id, bytes) in [
        ("signed", core.commit, commit.wire()),
        (
            "protected",
            core.commit,
            &[
                core.salt.as_slice(),
                &core.length.to_le_bytes(),
                payload.wire(),
            ]
            .concat(),
        ),
        ("build", core.payload, payload.wire()),
        ("opening", opening_id, opening.wire()),
        ("proof", opening_id, proof.as_slice()),
    ] {
        write_private(&dir.join(name(prefix, id, "nbe")), bytes);
    }
    let reference =
        |kind, id, bytes: usize| json!({"type":kind,"id":hex(id),"bytes":bytes.to_string()});
    let payload_ref = reference("EditPayload", core.payload, payload.wire().len());
    let filing_budget = budget(core.author);
    TrainingFixture {
        commitment: core.commit,
        account: core.author,
        work_account,
        commit: json!({"commit":reference("Commitment", core.commit, commit.wire().len()),"budget":filing_budget}),
        reveal: json!({"opening":reference("Reveal", opening_id, opening.wire().len()),"payload":payload_ref,"budget":filing_budget}),
        payload: payload_ref,
    }
}

pub(super) fn budget(account: Hash) -> Value {
    json!({"account":hex(account),"key_id":0,"requests":20,"expiry":"25","fee_cap":"0","spend_cap":"0"})
}

pub(super) fn agent(account: Hash) -> Value {
    json!({"source":{"head":true},"profile":"inert","budget":budget(account),"signals":0})
}

pub(super) fn hex(id: Hash) -> String {
    blake3::Hash::from_bytes(id).to_hex().to_string()
}

/// A new owner-only file. A Windows file inherits its private parent's
/// owner-only access.
fn write_private(path: &Path, bytes: &[u8]) {
    use std::io::Write;
    let mut options = fs::OpenOptions::new();
    options.create_new(true).write(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options.open(path).unwrap().write_all(bytes).unwrap();
}
