use std::{
    fs,
    path::{Path, PathBuf},
};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use nacre_codec::{Encode, Hash, HashContext, Hasher, VarU64};
use nacre_order::node::{At, BranchSnapshot, Check};
use serde_json::{Value, json};

use super::{Case, Key};
use super::{
    Outcome, array,
    c22::{bind_denied, endpoints, foreground, provision, publish_first},
    c29::{attach, checked_snapshot, stop},
    clients::{
        Endpoints, Fixture, Identity,
        Transport::{Tcp, Unix},
        private_dirs,
    },
    error,
    fixture::{atomic_write, hash_text},
    mcp::Session,
    text,
};

const PAGE: &str = "jobs/page";
const READ: &str = "jobs/read";
const OPERATIONS: &[&str] = &[PAGE, READ];
const OPERATOR: &[&str] = &[PAGE, READ, "node/stop"];
const COVERAGE: &[Key<'static>] = &[Key::Operation(PAGE), Key::Operation(READ)];
const PAGE_KIND: &str = "Page<Metric>";
#[cfg(unix)]
const PAGE_DISK_KIND: &str = PAGE_KIND;
#[cfg(windows)]
const PAGE_DISK_KIND: &str = "Page%3cMetric%3e";
const ARTIFACT: &str = "Artifact";
const READ_MAX: u32 = 1_048_576;

pub(super) const CASES: &[Case] = &[
    Case {
        name: "result_owners",
        covers: COVERAGE,
        run: result_owners,
    },
    Case {
        name: "frozen_result",
        covers: COVERAGE,
        run: frozen_result,
    },
];

pub(super) fn check_owners(inventory: &Value, operations: &[&str], registered: bool) {
    check_owner_rows(inventory, operations, registered);
    if registered {
        for alias in array(&inventory["data"]["registries"]["cli"]["aliases"]) {
            assert!(!operations.contains(&text(&alias["operation"])), "{alias}");
        }
    }
}

pub(super) fn check_owner_rows(inventory: &Value, operations: &[&str], registered: bool) {
    let registries = &inventory["data"]["registries"];
    for binding in ["cli", "mcp", "http"] {
        let rows = array(&registries[binding]["operations"]);
        for operation in operations {
            let row = rows.iter().find(|row| row["name"] == *operation).unwrap();
            assert_eq!(
                row["handler_registered"], registered,
                "{binding} {operation}"
            );
            let spelling = match binding {
                "cli" => format!("nacre {}", operation.replace('/', " ")),
                "mcp" => mcp_tool(operation),
                "http" => format!("/v1/{operation}"),
                _ => unreachable!(),
            };
            assert_eq!(row["spelling"], spelling);
        }
    }
}

fn mcp_tool(operation: &str) -> String {
    format!("nacre_{}", operation.replace(['/', '-'], "_"))
}

fn result_owners(_: &mut Fixture<'_>, inventory: &Value) -> Outcome {
    check_owners(inventory, OPERATIONS, true);
    Outcome::Passed
}

pub(super) fn envelope(code: &str, message: &str, hint: &str) -> Value {
    json!({"ok":false,"error":{"code":code,"message":message,"hint":hint,"deadline":null}})
}

fn ok(data: &Value) -> Value {
    json!({"ok":true,"data":data})
}

pub(super) struct Call {
    operation: &'static str,
    input: Value,
}

impl Call {
    pub(super) fn new(operation: &'static str, input: Value) -> Self {
        Self { operation, input }
    }

    fn page(id: &str, cursor: Option<&str>) -> Self {
        let mut input = json!({"job_id":id});
        if let Some(cursor) = cursor {
            input["cursor"] = json!(cursor);
        }
        Self::new(PAGE, input)
    }

    fn read(id: &str, offset: u64, length: u32) -> Self {
        Self::new(
            READ,
            json!({"id":id,"offset":offset.to_string(),"length":length}),
        )
    }

    pub(super) fn cli(&self, fixture: &Fixture<'_>, exit: i32) -> Value {
        self.cli_words(fixture, exit, self.operation.split('/'))
    }

    pub(super) fn cli_alias(&self, fixture: &Fixture<'_>, exit: i32, alias: &str) -> Value {
        self.cli_words(fixture, exit, alias.split(' '))
    }

    fn cli_words<'a>(
        &self,
        fixture: &Fixture<'_>,
        exit: i32,
        words: impl Iterator<Item = &'a str>,
    ) -> Value {
        let mut args: Vec<_> = words.map(str::to_owned).collect();
        for (field, value) in self.input.as_object().unwrap() {
            let flag = field.replace('_', "-");
            match value {
                Value::String(value) => args.push(format!("--{flag}={value}")),
                _ => args.push(format!("--{flag}={value}")),
            }
        }
        fixture.cli_json(&args.iter().map(String::as_str).collect::<Vec<_>>(), exit)
    }

    pub(super) fn mcp(&self, session: &mut Session) -> Value {
        let tool = mcp_tool(self.operation);
        let reply = session.call(&tool, &self.input.to_string());
        Self::mcp_envelope(reply)
    }

    pub(super) fn approved_mcp(&self, fixture: &Fixture<'_>, session: &mut Session) -> Value {
        match fixture.reviewed_tool(session, self.operation, &self.input.to_string()) {
            Ok(reply) => Self::mcp_envelope(reply),
            Err(refusal) => refusal,
        }
    }

    fn mcp_envelope(reply: Value) -> Value {
        let value = &reply["structuredContent"];
        assert!(value["ok"].is_boolean(), "{reply}");
        assert_eq!(reply["isError"] == true, value["ok"] == false, "{reply}");
        value.clone()
    }

    pub(super) fn http(&self, endpoints: &Endpoints, handle: &str, status: u16, expected: &Value) {
        let path = format!("/v1/{}", self.operation);
        let body = self.input.to_string();
        for transport in [Unix, Tcp] {
            assert_eq!(
                endpoints.post(transport, &path, handle, &body, status),
                *expected,
                "{path} {body}"
            );
        }
    }

    pub(super) fn http_review_refusal(
        &self,
        fixture: &Fixture<'_>,
        endpoints: &Endpoints,
        handle: &str,
        status: u16,
        expected: &Value,
    ) {
        let path = format!("/v1/{}", self.operation);
        let body = self.input.to_string();
        let mut request = endpoints.request(Unix, &path, handle, &body);
        request
            .headers
            .push(("X-Nacre-Review", fixture.bootstrap()));
        assert_eq!(endpoints.send(Unix, request, status), *expected, "{path}");
    }
}

fn at_json(at: At) -> Value {
    json!({"network":at.network,"fork":at.fork,"height":at.height.to_string(),
        "block_id":hash_text(at.block_id)})
}

fn api_id(kind: &str, bytes: &[u8]) -> Hash {
    let mut hash = Hasher::new(HashContext::ApiObject);
    hash.update(&VarU64(kind.len() as u64).encode_to_vec());
    hash.update(kind.as_bytes());
    hash.update(bytes);
    hash.finalize()
}

#[cfg(unix)]
fn write_object(path: &Path, bytes: &[u8]) {
    use std::os::unix::fs::PermissionsExt;

    atomic_write(path, bytes).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o400)).unwrap();
}

#[cfg(windows)]
fn write_object(path: &Path, bytes: &[u8]) {
    use nacre_host::windows::{
        commit::Stage,
        files::{Directory, Name},
    };

    let directory = Directory::open_private(path.parent().unwrap()).unwrap();
    let name = Name::native(path.file_name().unwrap()).unwrap();
    let mut stage = Stage::create(&directory).unwrap();
    stage.write_at(0, bytes).unwrap();
    stage.seal().unwrap();
    stage
        .publish_new(&directory, &name, &mut |_| Ok(()))
        .unwrap();
}

#[cfg(unix)]
fn file_stamp(path: &Path) -> Hash {
    use std::os::unix::fs::MetadataExt;

    let metadata = fs::metadata(path).unwrap();
    let mut identity = Vec::new();
    for field in [
        metadata.dev().to_le_bytes(),
        metadata.ino().to_le_bytes(),
        metadata.mtime().to_le_bytes(),
        metadata.mtime_nsec().to_le_bytes(),
        metadata.ctime().to_le_bytes(),
        metadata.ctime_nsec().to_le_bytes(),
    ] {
        identity.extend(field);
    }
    blake3::derive_key("nacre/local/job-file-stamp/v2", &identity)
}

/// The product's Windows stamp: volume, file ID, last write and change time.
#[cfg(windows)]
fn file_stamp(path: &Path) -> Hash {
    use std::os::windows::io::AsHandle;

    let denied = fs::OpenOptions::new().write(true).open(path).unwrap_err();
    assert_eq!(denied.kind(), std::io::ErrorKind::PermissionDenied);
    let file = fs::File::open(path).unwrap();
    let meta = nacre_host::windows::files::stamp(file.as_handle()).unwrap();
    let mut identity = Vec::new();
    identity.extend(meta.identity.volume_serial.to_le_bytes());
    identity.extend(meta.identity.id);
    identity.extend(meta.last_write.to_le_bytes());
    identity.extend(meta.change.to_le_bytes());
    blake3::derive_key("nacre/local/job-file-stamp/windows/v1", &identity)
}

struct Frozen {
    job_id: String,
    page_id: String,
    artifact_id: String,
    page_path: PathBuf,
    stream: Vec<u8>,
    descriptor: Vec<u8>,
    pages: [Value; 2],
    cursor: String,
}

impl Frozen {
    // Job creation is gated pending combined accounting. Seed the two-page
    // v2 publication while stopped, then let the foreground writer reopen it.
    fn seed(data: &Path, name: &str, snapshot: BranchSnapshot, genesis: Hash, id: Hash) -> Self {
        let at = snapshot.head;
        let principal = blake3::derive_key("nacre/local/job-principal/v1", name.as_bytes());
        let key = [73u8; 32];
        let limit = 1u8;
        let mut context = blake3::Hasher::new_keyed(&key);
        context.update(b"nacre local job pages v2");
        context.update(&principal);
        context.update(&id);
        context.update(PAGE_KIND.as_bytes());
        context.update(&[limit]);
        context.update(&genesis);
        context.update(&snapshot.split_id);
        context.update(&snapshot.revision.to_le_bytes());
        for point in [at, at] {
            context.update(&point.network.to_le_bytes());
            context.update(&point.fork.to_le_bytes());
            context.update(&point.height.to_le_bytes());
            context.update(&point.block_id);
        }
        let mut cursor_hash = context.clone();
        let ordinal = 1u64.to_le_bytes();
        cursor_hash.update(b"cursor");
        cursor_hash.update(&ordinal);
        let cursor = URL_SAFE_NO_PAD
            .encode([ordinal.as_slice(), cursor_hash.finalize().as_bytes()].concat());
        let pages = [Some(cursor.as_str()), None].map(|next| {
            let number = if next.is_some() { "0" } else { "1" };
            json!({"items":[{"at":at_json(at),"name":"fixture","unit":"count","value":number}],
                "next_cursor":next})
        });

        let mut stream = Vec::new();
        let slots = pages.each_ref().map(|page| {
            let raw = serde_json::to_vec(page).unwrap();
            let start = stream.len() as u64;
            stream.extend(u32::try_from(raw.len()).unwrap().to_le_bytes());
            stream.extend(&raw);
            let end = stream.len() as u64;
            [
                start.to_le_bytes().as_slice(),
                &end.to_le_bytes(),
                blake3::hash(&raw).as_bytes(),
            ]
            .concat()
        });
        let page_id = api_id(PAGE_KIND, &stream);
        let descriptor = serde_json::to_vec(&json!({
            "kind":PAGE_KIND,"at":at_json(at),"parts":"2","bytes":stream.len().to_string(),
            "digest":hash_text(page_id)
        }))
        .unwrap();
        let artifact_id = api_id(ARTIFACT, &descriptor);

        let mut scope = Vec::new();
        principal.encode(&mut scope);
        genesis.encode(&mut scope);
        at.network.encode(&mut scope);
        at.fork.encode(&mut scope);
        at.height.encode(&mut scope);
        at.block_id.encode(&mut scope);
        let scope = hash_text(blake3::derive_key(
            "nacre/local/job-object-scope/v1",
            &scope,
        ));
        let objects = data.join("local-objects");
        let records = objects.join("job-records").join(hash_text(principal));
        private_dirs(&records);
        let page_path = objects.join(format!("{scope}-{PAGE_DISK_KIND}-{}", hash_text(page_id)));
        let descriptor_path =
            objects.join(format!("{scope}-{ARTIFACT}-{}", hash_text(artifact_id)));
        write_object(&page_path, &stream);
        write_object(&descriptor_path, &descriptor);

        let stamp = [file_stamp(&descriptor_path), file_stamp(&page_path)].concat();
        let index_tag = |header: &[u8], bytes: &[u8]| {
            let mut mac = context.clone();
            mac.update(header);
            mac.update(&page_id);
            mac.update(&artifact_id);
            mac.update(bytes);
            mac.finalize()
        };
        let mut trailer = stamp.clone();
        trailer.extend(index_tag(b"stamps", &stamp).as_bytes());
        for (index, slot) in slots.into_iter().enumerate() {
            let ordinal = (index as u64).to_le_bytes();
            trailer.extend(&slot);
            trailer.extend(index_tag(&[b"offset", ordinal.as_slice()].concat(), &slot).as_bytes());
        }

        let point =
            json!({"network":at.network,"fork":at.fork,"height":at.height,"block_id":at.block_id});
        let original_grant = [42u8; 32];
        let record = json!({"principal":principal,"job":{
            "id":id,"grant":original_grant,"hosted":false,"at":point,"genesis":genesis,"head":point,
            "split_id":snapshot.split_id,"revision":snapshot.revision,
            "caps":{"requests":1,"fee_cap":0,"spend_cap":0,"expiry":null},"done":2,"total":2,
            "collection":{"kind":"Metric","limit":limit,"key":key},
            "state":{"Complete":{"page":{"id":page_id,"bytes":stream.len()},
                "descriptor":{"id":artifact_id,"bytes":descriptor.len()},"parts":2}}
        }});
        let mut body = serde_json::to_vec(&record).unwrap();
        body.extend(trailer);
        let seal = hash_text(blake3::derive_key("nacre/local/job-record/v2", &body));
        let path = records.join(format!("job-{}-{}.v2", hash_text(principal), hash_text(id)));
        assert!(!path.exists());
        atomic_write(&path, &[seal.as_bytes(), b"\n", &body].concat()).unwrap();
        Self {
            job_id: hash_text(id),
            page_id: hash_text(page_id),
            artifact_id: hash_text(artifact_id),
            page_path,
            stream,
            descriptor,
            pages,
            cursor,
        }
    }

    fn replace_page(&self) {
        let previous = file_stamp(&self.page_path);
        let replacement = self.page_path.with_extension("replacement");
        write_object(&replacement, &self.stream);
        fs::rename(replacement, &self.page_path).unwrap();
        assert_ne!(file_stamp(&self.page_path), previous);
    }

    fn check(&self, foreign: &Self, mut expect: impl FnMut(Call, u16, &Value)) {
        let stale = envelope("stale-cursor", "The cursor has expired or changed.", "");
        expect(Call::page(&self.job_id, None), 200, &ok(&self.pages[0]));
        expect(
            Call::page(&self.job_id, Some(&self.cursor)),
            200,
            &ok(&self.pages[1]),
        );
        expect(Call::page(&self.job_id, Some("%%%")), 409, &stale);
        expect(Call::page(&self.job_id, Some(&foreign.cursor)), 409, &stale);
        expect(Call::page(&foreign.job_id, None), 404, &error("not-found"));
        expect(Call::read(&foreign.page_id, 0, 1), 404, &error("not-found"));

        let bytes = self.stream.len() as u64;
        for (offset, length, expected) in [
            (0, 1, &self.stream[..1]),
            (3, 3, &self.stream[3..6]),
            (0, READ_MAX - 1, self.stream.as_slice()),
            (0, READ_MAX, self.stream.as_slice()),
            (bytes - 1, 2, &self.stream[self.stream.len() - 1..]),
            (bytes, 1, &[][..]),
        ] {
            expect(
                Call::read(&self.page_id, offset, length),
                200,
                &ok(&json!(URL_SAFE_NO_PAD.encode(expected))),
            );
        }
        for (offset, length) in [(bytes + 1, 1), (u64::MAX, 2)] {
            expect(
                Call::read(&self.page_id, offset, length),
                400,
                &error("invalid-argument"),
            );
        }
        expect(
            Call::read(&self.artifact_id, 0, READ_MAX),
            200,
            &ok(&json!(URL_SAFE_NO_PAD.encode(&self.descriptor))),
        );
    }
}

fn invalid_lengths(id: &str) -> [Call; 2] {
    [Call::read(id, 0, 0), Call::read(id, 0, READ_MAX + 1)]
}

fn frozen_result(fixture: &mut Fixture<'_>, _: &Value) -> Outcome {
    let data = fixture.data();
    let genesis = provision(&data);
    let at = publish_first(&data, &genesis, Check::Sample);
    let snapshot = checked_snapshot(fixture, &genesis, at);
    let seed = |identity, id| {
        let scope = fixture.attach_body(identity, OPERATIONS);
        Frozen::seed(
            &data,
            text(&scope["principal"]),
            snapshot,
            genesis.hash(),
            [id; 32],
        )
    };
    let operator = seed(Identity::Cli, 30);
    let assistant = seed(Identity::Mcp, 31);
    fixture.grants(OPERATOR, OPERATIONS);

    let mut mcp = fixture.mcp();
    for (cli, assistant) in [
        (
            Call::page(&operator.job_id, None),
            Call::page(&assistant.job_id, None),
        ),
        (
            Call::read(&operator.page_id, 0, 1),
            Call::read(&assistant.page_id, 0, 1),
        ),
    ] {
        assert_eq!(cli.cli(fixture, 2), error("unavailable"));
        assert_eq!(assistant.mcp(&mut mcp), error("unavailable"));
    }
    // CLI and MCP reject lengths outside the request schema before attaching.
    for call in invalid_lengths(&operator.page_id) {
        let reply = call.cli(fixture, 1);
        let hint = text(&reply["error"]["hint"]);
        assert!(hint.starts_with("Usage:\n"), "{reply}");
        assert_eq!(
            reply,
            envelope("invalid-argument", "Invalid operation arguments.", hint)
        );
        assert_eq!(call.mcp(&mut mcp), error("invalid-argument"));
    }
    mcp.close();

    let (mut child, started) = foreground(fixture, &[]);
    if bind_denied(&started) {
        assert_eq!(child.0.wait().unwrap().code(), Some(3));
        return Outcome::BindSkipped;
    }

    assert_eq!(started["ok"], true, "{started}");
    assert_eq!(started["data"]["head"], at_json(at));
    let bound = endpoints(&data);
    let scope = attach(fixture, &bound, OPERATOR);
    let handle = text(&scope["handle"]);
    let mut mcp = fixture.mcp();
    let operator_check = |call: Call, status, expected: &Value| {
        let exit = if status == 200 { 0 } else { 3 };
        assert_eq!(call.cli(fixture, exit), *expected, "{}", call.input);
        call.http(&bound, handle, status, expected);
    };
    operator.check(&assistant, operator_check);
    for call in invalid_lengths(&operator.page_id) {
        call.http(&bound, handle, 400, &error("invalid-argument"));
    }
    assistant.check(&operator, |call, _, expected| {
        assert_eq!(call.approved_mcp(fixture, &mut mcp), *expected, "{}", call.input);
    });

    let denied = error("permission-denied");
    fixture.grants(&["node/stop"], &[]);
    let continuation_and_read = |result: &Frozen| {
        [
            Call::page(&result.job_id, Some(&result.cursor)),
            Call::read(&result.page_id, 0, 1),
        ]
    };
    for call in continuation_and_read(&operator) {
        operator_check(call, 403, &denied);
    }
    for call in continuation_and_read(&assistant) {
        assert_eq!(call.mcp(&mut mcp), denied);
    }
    fixture.grants(OPERATOR, OPERATIONS);

    // Replacing a warmed page copy with identical bytes changes its identity.
    // The existing cursor and byte reference must both refuse the new copy.
    let unverified = envelope(
        "unverified",
        "The operation could not verify the required data.",
        "",
    );
    operator.replace_page();
    for call in continuation_and_read(&operator) {
        operator_check(call, 409, &unverified);
    }
    assert_eq!(
        Call::page(&assistant.job_id, Some(&assistant.cursor)).approved_mcp(fixture, &mut mcp),
        ok(&assistant.pages[1])
    );
    assistant.replace_page();
    for call in continuation_and_read(&assistant) {
        assert_eq!(call.approved_mcp(fixture, &mut mcp), unverified);
    }

    mcp.close();
    stop(fixture, child);
    Outcome::Passed
}
