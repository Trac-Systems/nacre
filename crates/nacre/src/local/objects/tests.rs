use std::{fs, os::unix::fs::PermissionsExt, path::Path, sync::OnceLock};

use nacre_codec::{Decode, HashContext, ListProof, Reader, VarU64, h};
use nacre_exam::View;
use nacre_ledger::Receipt;
use nacre_order::{BlockHeader, Checkpoint, node::At};
use nacre_replay::{Record, Stage, Traces};
use nacre_rules::{Genesis, ParameterTable};
use nacre_store::{Point, Release};

use super::*;
use crate::local::{
    owners::History,
    roots::tests::{TestTree, with_child_before_exec},
};

#[test]
fn writer_can_reopen_while_child_waits_to_exec() {
    let tree = TestTree::new();
    let root = object_root(&tree);
    let store = ObjectStore::open(&root).unwrap();
    with_child_before_exec(|| {
        assert!(matches!(ObjectStore::open(&root), Err(Code::Busy)));
        drop(store);
        let _reopened = ObjectStore::open(&root).unwrap();
        assert!(matches!(ObjectStore::open(&root), Err(Code::Busy)));
    });
}

struct Unreadable;

impl Read for Unreadable {
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        panic!("a stored endpoint must be resolved without staging input");
    }
}

pub(super) struct ReadFailure(pub(super) rustix::io::Errno);

impl Read for ReadFailure {
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        Err(self.0.into())
    }
}

#[test]
fn checked_endpoint_reuses_exact_verified_bytes() {
    let fixture = Fixture::get();
    let tree = TestTree::new();
    let root = object_root(&tree);
    for (height, kind, stage) in [
        (0, "Genesis", Stage::Genesis),
        (1, "BlockHeader", Stage::MainOne),
    ] {
        let context = fixture.context(height);
        let key = scope_key(principal_key("operator"), &context);
        let bytes = fixture
            .traces
            .get(stage, kind, &context.at.block_id)
            .unwrap()
            .wire();
        let expected = Reference::declared(kind, bytes.len() as u64, context.at.block_id).unwrap();
        let mut store = ObjectStore::open(&root).unwrap();
        let mut scope = Scope {
            store: &mut store,
            context,
            key,
        };
        assert!(matches!(scope.resolve(kind, expected), Err(Code::NotFound)));
        assert_eq!(scope.retain_checked(expected, &mut &*bytes), Ok(expected));
        drop(store);

        let mut store = ObjectStore::open(&root).unwrap();
        let mut scope = Scope {
            store: &mut store,
            context: fixture.context(height),
            key,
        };
        assert_eq!(
            scope.retain_checked(expected, &mut Unreadable),
            Ok(expected)
        );
        let object = scope.resolve(kind, expected).unwrap();
        assert_eq!(object.read(0, PART_BYTES).unwrap(), bytes);
        let wrong_length = Reference {
            bytes: expected.bytes - 1,
            ..expected
        };
        assert_eq!(
            scope.retain_checked(wrong_length, &mut Unreadable),
            Err(Code::Unverified)
        );

        let path = tree
            .0
            .join("local-objects")
            .join(object_name(key, expected));
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        fs::write(&path, vec![0; bytes.len()]).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o400)).unwrap();
        assert_eq!(
            scope.retain_checked(expected, &mut Unreadable),
            Err(Code::Unverified)
        );
    }
}

#[test]
fn endpoint_publication_reserves_rounded_disk_and_an_inode() {
    let block = 4096;
    let required = 2 * block;
    for bytes in [274, 591, 4096] {
        assert_eq!(
            check_publication_space(bytes, block, required - 1, Some(1)),
            Err(Code::LimitExceeded)
        );
        for available in [required, required + 1] {
            assert_eq!(
                check_publication_space(bytes, block, available, Some(1)),
                Ok(())
            );
        }
    }
    assert_eq!(
        check_publication_space(4097, block, required, Some(1)),
        Err(Code::LimitExceeded)
    );
    for inodes in [Some(1), Some(2), None] {
        assert_eq!(
            check_publication_space(591, block, required, inodes),
            Ok(())
        );
    }
    assert_eq!(
        check_publication_space(591, block, required, Some(0)),
        Err(Code::LimitExceeded)
    );
    assert_eq!(
        check_publication_space(591, 0, required, Some(1)),
        Err(Code::Unavailable)
    );
    assert_eq!(
        check_publication_space(1, u128::MAX, u128::MAX, Some(1)),
        Err(Code::LimitExceeded)
    );
    assert_eq!(check_publication_space(0, block, block, Some(1)), Ok(()));
    assert_eq!(
        check_publication_space(8 * (1 << 30) + 1, block, 9 * (1 << 30), Some(1)),
        Ok(())
    );
}

#[test]
fn object_stream_io_keeps_the_native_error_and_allows_another_attempt() {
    use rustix::io::Errno;

    let fixture = Fixture::get();
    let context = fixture.context(0);
    let bytes = fixture.record(Stage::Genesis, "Genesis").wire();
    let reference =
        Reference::declared("Genesis", bytes.len() as u64, context.at.block_id).unwrap();
    let key = scope_key(principal_key("operator"), &context);
    let tree = TestTree::new();
    let mut store = ObjectStore::open(&object_root(&tree)).unwrap();
    let mut scope = Scope {
        store: &mut store,
        context,
        key,
    };
    for (errno, code) in [
        (Errno::ACCESS, Code::PermissionDenied),
        (Errno::NFILE, Code::LimitExceeded),
        (Errno::MFILE, Code::LimitExceeded),
        (Errno::NOSPC, Code::LimitExceeded),
    ] {
        let mut partial = (&bytes[..5]).chain(ReadFailure(errno));
        assert_eq!(scope.import(reference, &mut partial), Err(code));
        assert!(matches!(
            scope.resolve("Genesis", reference),
            Err(Code::NotFound)
        ));
        assert!(!tree.0.join("local-objects").join(STAGED).exists());
    }
    assert_eq!(scope.import(reference, &mut &*bytes), Ok(reference));
}

#[test]
fn failed_directory_sync_retries_the_same_published_endpoint() {
    use std::os::unix::fs::MetadataExt;

    let fixture = Fixture::get();
    let context = fixture.context(0);
    let bytes = fixture.record(Stage::Genesis, "Genesis").wire();
    let reference =
        Reference::declared("Genesis", bytes.len() as u64, context.at.block_id).unwrap();
    let key = scope_key(principal_key("operator"), &context);
    let tree = TestTree::new();
    let root = object_root(&tree);
    let dir = tree.0.join("local-objects");
    let path = dir.join(object_name(key, reference));
    let mut store = ObjectStore::open(&root).unwrap();
    let mut scope = Scope {
        store: &mut store,
        context,
        key,
    };
    for (errno, code) in [
        (rustix::io::Errno::NOSPC, Code::LimitExceeded),
        (rustix::io::Errno::IO, Code::Unverified),
    ] {
        scope.store.publication_sync_error = Some(errno.into());
        assert_eq!(scope.retain_checked(reference, &mut &*bytes), Err(code));
        assert_eq!(fs::read(&path).unwrap(), bytes);
        assert!(!dir.join(STAGED).exists());
    }
    let installed = fs::metadata(&path).unwrap().ino();
    assert_eq!(
        scope.retain_checked(reference, &mut Unreadable),
        Ok(reference)
    );
    assert_eq!(fs::metadata(&path).unwrap().ino(), installed);
    drop(store);
    let mut store = ObjectStore::open(&root).unwrap();
    let mut scope = Scope {
        store: &mut store,
        context: fixture.context(0),
        key,
    };
    assert_eq!(
        scope.retain_checked(reference, &mut Unreadable),
        Ok(reference)
    );
    assert_eq!(fs::metadata(path).unwrap().ino(), installed);
}

#[tokio::test]
async fn running_chain_block_reports_descriptor_shortage_and_serves_again() {
    use std::{os::fd::AsFd, process::Command};

    use nix::sys::resource::{Resource::RLIMIT_NOFILE, getrlimit, setrlimit};
    use serde_json::json;
    use tokio::net::UnixStream;

    use crate::local::{auth::Peer, connection, daemon::tests::descriptor_budget_fixture};

    // The limit is process-wide. The child runs only this test.
    const CHILD: &str = "NACRE_TEST_CHAIN_BLOCK_DESCRIPTORS_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let output = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "local::objects::tests::running_chain_block_reports_descriptor_shortage_and_serves_again"])
            .env(CHILD, "1")
            .output().unwrap();
        assert!(
            output.status.success(),
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }

    let (tree, admission, handles) = descriptor_budget_fixture().await;
    let root = admission.update(|_, node| node.2.clone()).unwrap();
    let probe = root.launcher_dir().as_fd();
    let (soft, hard) = getrlimit(RLIMIT_NOFILE).unwrap();
    // Grow the initial macOS descriptor table before lowering its soft limit.
    drop(rustix::io::fcntl_dupfd_cloexec(probe, 63).unwrap());
    let request = async |client, server: UnixStream| {
        let peer = Peer::from_host_unix(&server).unwrap();
        let (reply, ()) = tokio::join!(
            connection::exchange(
                client,
                "/v1/chain/block",
                &handles[0],
                br#"{"source":{"height":"0"}}"#
            ),
            connection::serve_one(&admission, server, "localhost", Some(peer)),
        );
        serde_json::from_slice::<serde_json::Value>(&reply.unwrap().body).unwrap()
    };
    let (message, hint) = RefusalReason::DescriptorShortage.text();
    let shortage = json!({"ok":false,"error":{
        "code":"limit-exceeded","deadline":null,"message":message,"hint":hint
    }});
    // The read needs two free descriptors. Admission samples host memory
    // first, which Linux's cgroup walk needs more for.
    let needed = nacre_host::sampled_descriptors(2);
    for free in [0, needed - 1, needed, needed + 1] {
        let (client, server) = UnixStream::pair().unwrap();
        setrlimit(RLIMIT_NOFILE, 64, hard).unwrap();
        let mut held = Vec::new();
        loop {
            match probe.try_clone_to_owned() {
                Ok(fd) => held.push(fd),
                Err(error) => {
                    assert_eq!(
                        error.raw_os_error(),
                        Some(rustix::io::Errno::MFILE.raw_os_error())
                    );
                    break;
                }
            }
        }
        held.truncate(held.len().checked_sub(free).unwrap());
        let reply = request(client, server).await;
        drop(held);
        setrlimit(RLIMIT_NOFILE, soft, hard).unwrap();
        if free < needed {
            assert_eq!(reply, shortage, "free descriptors: {free}");
        } else {
            assert_eq!(reply["ok"], true, "free descriptors: {free}: {reply}");
            assert_eq!(reply["data"]["type"], "Genesis");
            assert_eq!(reply["data"]["bytes"], "274");
        }
    }

    assert!(matches!(ObjectStore::open(&root), Err(Code::Busy)));
    let (client, server) = UnixStream::pair().unwrap();
    assert_eq!(request(client, server).await["data"]["type"], "Genesis");

    let path = tree.0.join("data/local-objects");
    fs::set_permissions(&path, fs::Permissions::from_mode(0o000)).unwrap();
    let (client, server) = UnixStream::pair().unwrap();
    let denied = request(client, server).await;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(denied["error"]["code"], "permission-denied");
    assert_eq!(
        denied["error"]["hint"],
        RefusalReason::HostAccessDenied.text().1
    );
    let (client, server) = UnixStream::pair().unwrap();
    assert_eq!(request(client, server).await["data"]["type"], "Genesis");
}

struct Fixture {
    traces: Traces,
    genesis: Genesis,
    table: ParameterTable,
}

impl Fixture {
    fn get() -> &'static Self {
        static FIXTURE: OnceLock<Fixture> = OnceLock::new();
        FIXTURE.get_or_init(Self::new)
    }

    fn new() -> Self {
        let repo = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let traces = Traces::load(repo).unwrap();
        let genesis_file = traces.file(Stage::Genesis);
        let wire = |kind| {
            genesis_file
                .records()
                .find(|r| r.kind() == kind)
                .unwrap()
                .wire()
        };
        let genesis = Genesis::decode_exact(wire("Genesis")).unwrap();
        let table = ParameterTable::decode_exact(wire("ParameterTable")).unwrap();
        Self {
            traces,
            genesis,
            table,
        }
    }

    fn record(&self, stage: Stage, kind: &str) -> &Record {
        self.traces
            .file(stage)
            .records()
            .find(|r| r.kind() == kind)
            .unwrap()
    }

    fn context(&self, height: u64) -> Context<'_> {
        Context {
            at: At::from(self.release_at(height).unwrap()),
            genesis: self.genesis.hash(),
            parameters: &self.table,
            edit_limits: nacre_edit::Limits::production(),
            history: self,
            manifest: None,
            local_export: false,
        }
    }
}

impl History for Fixture {
    fn release_at(&self, height: u64) -> Result<Release> {
        if height == 0 {
            return Ok(Release::new(
                self.genesis.network.id(),
                0,
                self.genesis.hash(),
                Point {
                    height: 0,
                    model: self.genesis.zero_model,
                },
            )
            .unwrap());
        }
        let block = [Stage::MainOne, Stage::MainTwo]
            .into_iter()
            .flat_map(|stage| self.traces.file(stage).blocks())
            .find(|b| b.height == height)
            .ok_or(Code::MissingData)?;
        let stage = if height <= self.traces.height(Stage::MainOne) {
            Stage::MainOne
        } else {
            Stage::MainTwo
        };
        let header = self
            .traces
            .get(stage, "BlockHeader", &block.id)
            .map_err(|_| Code::MissingData)?;
        let header = BlockHeader::decode_exact(header.wire()).unwrap();
        Ok(Release::new(
            header.network,
            header.fork,
            header.id(),
            Point {
                height,
                model: header.model,
            },
        )
        .unwrap())
    }

    fn training_at(&self, _: u64) -> Result<nacre_order::node::TrainingWire> {
        Err(Code::MissingData)
    }

    fn header_at(&self, at: At) -> Result<nacre_order::HeaderEnvelope> {
        if at.height == 0 || At::from(self.release_at(at.height)?) != at {
            return Err(Code::WrongBranch);
        }
        let stage = if at.height <= self.traces.height(Stage::MainOne) {
            Stage::MainOne
        } else {
            Stage::MainTwo
        };
        let header = self
            .traces
            .get(stage, "BlockHeader", &at.block_id)
            .map_err(|_| Code::MissingData)?;
        owners::checked_envelope(
            &BlockHeader::decode_exact(header.wire()).unwrap(),
            at.block_id,
        )
    }

    // The trace histories have a single policy-0 table.
    fn transaction_rules(&self, at: At) -> Result<&ParameterTable> {
        if at.height == 0 {
            return Err(Code::NotFound);
        }
        Ok(&self.table)
    }

    fn block_height(&self, id: Hash) -> Result<Option<u64>> {
        Ok([Stage::MainOne, Stage::MainTwo]
            .into_iter()
            .flat_map(|stage| self.traces.file(stage).blocks())
            .find(|block| block.id == id)
            .map(|block| block.height))
    }
}

fn object_root(tree: &TestTree) -> Root {
    Root::approve_data(tree.0.to_str().unwrap()).unwrap()
}

fn check(context: &Context<'_>, kind: &str, raw: &[u8]) -> Result<Hash> {
    owners::codec(kind)?.verify(context, raw.len() as u64, &mut &*raw)
}

fn publish(
    store: &mut ObjectStore,
    scope: Hash,
    context: &Context<'_>,
    kind: &str,
    raw: &[u8],
) -> Result<Reference> {
    store.install(
        scope,
        context,
        owners::codec(kind)?,
        raw.len() as u64,
        None,
        &mut &*raw,
    )
}

fn read(
    store: &ObjectStore,
    scope: Hash,
    context: &Context<'_>,
    kind: &str,
    reference: Reference,
) -> Result<Vec<u8>> {
    let file = store.verify(scope, context, owners::codec(kind)?, reference)?;
    let opened = VerifiedObject {
        file,
        reference,
        _scope: PhantomData,
    };
    opened.read(0, PART_BYTES)
}

#[test]
fn import_and_use_check_exact_type_length_decoder_and_id() {
    let fixture = Fixture::get();
    let context = fixture.context(0);
    let tree = TestTree::new();
    let mut store = ObjectStore::open(&object_root(&tree)).unwrap();
    let view = owners::codec("View").unwrap();
    let scope = scope_key(principal_key("Alice"), &context);
    let bytes = View::new([1; 32], &[]).unwrap().encode_to_vec();
    let id = h(HashContext::ExamView, &bytes);
    let expected = Reference::declared("View", bytes.len() as u64, id).unwrap();
    assert_eq!(
        Reference::from_value(&expected.into_value(), "View"),
        Ok(expected)
    );
    assert_eq!(
        Reference::from_value(&expected.into_value(), "view"),
        Err(Code::InvalidArgument)
    );
    assert_eq!(
        Reference::declared("view", expected.bytes, id),
        Err(Code::InvalidArgument)
    );
    assert_eq!(
        Reference::declared("JSON", expected.bytes, id),
        Err(Code::InvalidArgument)
    );
    assert_eq!(
        store.install(
            scope,
            &context,
            view,
            expected.bytes - 1,
            Some(id),
            &mut bytes.as_slice()
        ),
        Err(Code::InvalidArgument)
    );
    assert_eq!(
        store.install(
            scope,
            &context,
            view,
            expected.bytes + 1,
            Some(id),
            &mut bytes.as_slice()
        ),
        Err(Code::InvalidArgument)
    );
    assert_eq!(
        store.install(
            scope,
            &context,
            view,
            expected.bytes,
            Some([0; 32]),
            &mut bytes.as_slice()
        ),
        Err(Code::Unverified)
    );
    let mut invalid = bytes.clone();
    invalid[0] = 2;
    assert_eq!(
        check(&context, "View", &invalid),
        Err(Code::InvalidArgument)
    );
    assert_eq!(
        check(&context, "View", br#"{"base":[],"posts":[]}"#),
        Err(Code::InvalidArgument)
    );

    assert_eq!(
        store.install(
            scope,
            &context,
            view,
            expected.bytes,
            Some(id),
            &mut bytes.as_slice()
        ),
        Ok(expected)
    );
    assert_eq!(
        publish(&mut store, scope, &context, "View", &bytes),
        Ok(expected)
    );
    assert_eq!(
        read(&store, scope, &context, "View", expected),
        Ok(bytes.clone())
    );
    assert_eq!(
        read(&store, scope, &context, "Artifact", expected),
        Err(Code::InvalidArgument)
    );
    assert_eq!(
        read(
            &store,
            scope,
            &context,
            "View",
            Reference {
                bytes: expected.bytes + 1,
                ..expected
            }
        ),
        Err(Code::Unverified)
    );

    // Simulate out-of-band damage after a valid import. Check both a
    // canonical but different object and an invalid owner record.
    let path = tree
        .0
        .join("local-objects")
        .join(object_name(scope, expected));
    for malformed in [false, true] {
        let mut corrupt = bytes.clone();
        let index = if malformed { 0 } else { 2 };
        corrupt[index] ^= 0x80;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        fs::write(&path, corrupt).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o400)).unwrap();
        assert_eq!(
            read(&store, scope, &context, "View", expected),
            Err(Code::Unverified)
        );
        assert_eq!(
            publish(&mut store, scope, &context, "View", &bytes),
            Err(Code::Unverified)
        );
    }
}

#[test]
fn private_namespace_binds_principal_genesis_and_full_endpoint_across_reopen() {
    let fixture = Fixture::get();
    let context = fixture.context(1);
    let tree = TestTree::new();
    let root = object_root(&tree);
    let scope = scope_key(principal_key("Alice"), &context);
    let view = View::new([1; 32], &[]).unwrap().encode_to_vec();
    let reference = {
        let mut store = ObjectStore::open(&root).unwrap();
        assert!(matches!(ObjectStore::open(&root), Err(Code::Busy)));
        assert!(root.open_dir("local-objects").is_err());
        assert!(root.create_private("local-objects/file").is_err());
        publish(&mut store, scope, &context, "View", &view).unwrap()
    };
    let stage = tree.0.join("local-objects").join(STAGED);
    fs::write(&stage, b"abandoned").unwrap();
    let store = ObjectStore::open(&root).unwrap();
    assert!(!stage.exists());
    assert_eq!(read(&store, scope, &context, "View", reference), Ok(view));
    assert_eq!(
        read(
            &store,
            scope_key(principal_key("Bob"), &context),
            &context,
            "View",
            reference
        ),
        Err(Code::NotFound)
    );
    for at in [
        At {
            height: 2,
            ..context.at
        },
        At {
            block_id: [11; 32],
            ..context.at
        },
        At {
            fork: 17,
            ..context.at
        },
        At {
            network: context.at.network + 1,
            ..context.at
        },
    ] {
        let changed = Context { at, ..context };
        let other_scope = scope_key(principal_key("Alice"), &changed);
        assert_eq!(
            read(&store, other_scope, &changed, "View", reference),
            Err(Code::NotFound)
        );
    }
    let different_genesis = Context {
        genesis: [9; 32],
        ..context
    };
    let other_scope = scope_key(principal_key("Alice"), &different_genesis);
    assert_eq!(
        read(&store, other_scope, &different_genesis, "View", reference),
        Err(Code::NotFound)
    );
}

#[test]
fn signed_transaction_and_announcement_use_whole_copy_locators() {
    let fixture = Fixture::get();
    let context = fixture.context(36);
    let signed = fixture.record(Stage::MainTwo, "SignedTx");
    let mut reader = Reader::new(signed.wire());
    let policy = nacre_ledger::AuthorityPolicy::from_table(&fixture.table).unwrap();
    let tx = nacre_ledger::SignedTx::read(&mut reader, policy).unwrap();
    assert_eq!(check(&context, "SignedTx", signed.wire()), Ok(signed.id()));
    assert_eq!(
        check(&context, "Tx", tx.core),
        Ok(h(HashContext::Tx, tx.core))
    );
    assert_ne!(signed.id(), h(HashContext::Tx, tx.core));
    assert_eq!(
        check(&context, "SignedTx", tx.core),
        Err(Code::InvalidArgument)
    );
    assert_eq!(
        check(&context, "Tx", signed.wire()),
        Err(Code::InvalidArgument)
    );
    let wrong = Context {
        at: At {
            fork: 78,
            ..context.at
        },
        ..context
    };
    assert_eq!(check(&wrong, "Tx", tx.core), Err(Code::WrongBranch));

    let mut quote = Vec::new();
    1u16.encode(&mut quote);
    context.at.network.encode(&mut quote);
    context.at.fork.encode(&mut quote);
    [21; 32].encode(&mut quote);
    9u64.encode(&mut quote);
    [23; 32].encode(&mut quote);
    1u8.encode(&mut quote);
    quote.extend_from_slice(&fixture.release_at(36).unwrap().encode());
    17u128.encode(&mut quote);
    19u128.encode(&mut quote);
    128u32.encode(&mut quote);
    31u32.encode(&mut quote);
    0u32.encode(&mut quote);
    72u64.encode(&mut quote);
    let quote_id = h(HashContext::ProviderQuote, &quote);
    assert_eq!(
        check(&context, "Announcement", &quote),
        Err(Code::InvalidArgument)
    );
    let mut announcement = quote;
    VarU64(3374).encode(&mut announcement);
    announcement.extend_from_slice(&[0; 3374]);
    let locator = h(
        HashContext::TransportObject,
        &[&[1, 0, 58], announcement.as_slice()].concat(),
    );
    assert_ne!(locator, quote_id);
    assert_eq!(check(&context, "Announcement", &announcement), Ok(locator));
    assert_eq!(
        check(&wrong, "Announcement", &announcement),
        Err(Code::WrongBranch)
    );
    let tree = TestTree::new();
    let mut store = ObjectStore::open(&object_root(&tree)).unwrap();
    let scope = scope_key(principal_key("Alice"), &context);
    assert_eq!(
        store.install(
            scope,
            &context,
            owners::codec("Announcement").unwrap(),
            announcement.len() as u64,
            Some(quote_id),
            &mut announcement.as_slice()
        ),
        Err(Code::Unverified)
    );
}

#[test]
fn protocol_receipts_proofs_and_indexes_require_their_current_versions() {
    let fixture = Fixture::get();
    let genesis = fixture.context(0);
    let head = fixture.context(36);
    let balance = fixture.record(Stage::Genesis, "BalanceProof");
    assert_eq!(
        check(&genesis, "BalanceProof", balance.wire()),
        Ok(balance.id())
    );
    assert_eq!(
        check(&head, "BalanceProof", balance.wire()),
        Err(Code::WrongBranch)
    );
    reject_version(&genesis, "BalanceProof", balance.wire());
    let dispute = fixture.record(Stage::MainTwo, "ItemDispute");
    assert_eq!(
        check(&head, "ItemDispute", dispute.wire()),
        Ok(dispute.id())
    );
    reject_version(&head, "ItemDispute", dispute.wire());
    assert_eq!(check(&head, "ItemDispute", &[0; 2649]), Err(Code::TooLarge));

    let checkpoint = Checkpoint {
        network: head.at.network,
        fork: head.at.fork,
        genesis: head.genesis,
        height: head.at.height,
        block_id: head.at.block_id,
        chainwork: 1,
        lookback_start: 4,
        lookback_root: [7; 32],
    }
    .encode_to_vec();
    assert!(check(&head, "Checkpoint", &checkpoint).is_ok());
    reject_version(&head, "Checkpoint", &checkpoint);
    let mut snapshot = vec![2, 0];
    genesis.at.network.encode(&mut snapshot);
    genesis.at.fork.encode(&mut snapshot);
    genesis.at.height.encode(&mut snapshot);
    genesis.at.block_id.encode(&mut snapshot);
    snapshot.extend_from_slice(fixture.record(Stage::Genesis, "State").wire());
    fixture.genesis.zero_model.encode(&mut snapshot);
    fixture.genesis.rules.encode(&mut snapshot);
    [9; 32].encode(&mut snapshot);
    3u64.encode(&mut snapshot);
    assert_eq!(
        check(&genesis, "SnapshotIndex", &snapshot),
        Ok(h(HashContext::SnapshotIndex, &snapshot))
    );
    reject_version(&genesis, "SnapshotIndex", &snapshot);

    let signed = fixture.record(Stage::MainTwo, "SignedTx").wire();
    let mut reader = Reader::new(signed);
    let policy = nacre_ledger::AuthorityPolicy::from_table(&fixture.table).unwrap();
    let tx = nacre_ledger::SignedTx::read(&mut reader, policy).unwrap();
    let id = h(HashContext::Tx, tx.core);
    let path = ListProof::new(0, 1, Vec::new()).unwrap();
    let mut tx_proof = vec![2, 0];
    head.at.block_id.encode(&mut tx_proof);
    tx_proof.extend_from_slice(signed);
    path.encode(&mut tx_proof);
    path.encode(&mut tx_proof);
    let tx_locator = h(
        HashContext::TransportObject,
        &[&[1, 0, 67], tx_proof.as_slice()].concat(),
    );
    assert_eq!(check(&head, "TxProof", &tx_proof), Ok(tx_locator));
    reject_version(&head, "TxProof", &tx_proof);
    let receipt = fixture
        .traces
        .file(Stage::MainTwo)
        .records()
        .filter(|record| record.kind() == "Receipt")
        .find(|record| Receipt::decode_exact(record.wire()).unwrap().tx_id == id)
        .unwrap();
    assert_eq!(check(&head, "Receipt", receipt.wire()), Ok(receipt.id()));
    let mut receipt_proof = vec![2, 0];
    receipt_proof.extend_from_slice(&tx_proof);
    receipt_proof.extend_from_slice(receipt.wire());
    path.encode(&mut receipt_proof);
    let receipt_locator = h(
        HashContext::TransportObject,
        &[&[1, 0, 55], receipt_proof.as_slice()].concat(),
    );
    assert_eq!(
        check(&head, "ReceiptProof", &receipt_proof),
        Ok(receipt_locator)
    );
    reject_version(&head, "ReceiptProof", &receipt_proof);
    let mut wrong_receipt = receipt_proof.clone();
    wrong_receipt[2] = 1;
    assert_eq!(
        check(&head, "ReceiptProof", &wrong_receipt),
        Err(Code::InvalidArgument)
    );

    let block = fixture
        .traces
        .get(Stage::MainTwo, "BlockHeader", &head.at.block_id)
        .unwrap();
    let mut ancestry = vec![6, 0];
    fixture
        .release_at(35)
        .unwrap()
        .block_id
        .encode(&mut ancestry);
    1u8.encode(&mut ancestry);
    ancestry.extend_from_slice(block.wire());
    let ancestry_locator = h(
        HashContext::TransportObject,
        &[&[1, 0, 56], ancestry.as_slice()].concat(),
    );
    assert_eq!(check(&head, "Ancestry", &ancestry), Ok(ancestry_locator));
    reject_version(&head, "Ancestry", &ancestry);
    let mut wrong_ancestry = ancestry.clone();
    wrong_ancestry[2] ^= 1;
    assert_eq!(
        check(&head, "Ancestry", &wrong_ancestry),
        Err(Code::InvalidArgument)
    );

    let tree = TestTree::new();
    let mut store = ObjectStore::open(&object_root(&tree)).unwrap();
    let scope = scope_key(principal_key("Alice"), &head);
    for (kind, raw, id) in [
        ("TxProof", tx_proof, tx_locator),
        ("ReceiptProof", receipt_proof, receipt_locator),
        ("Ancestry", ancestry, ancestry_locator),
    ] {
        let reference = Reference::declared(kind, raw.len() as u64, id).unwrap();
        assert_eq!(publish(&mut store, scope, &head, kind, &raw), Ok(reference));
        let path = tree
            .0
            .join("local-objects")
            .join(format!("{}-{kind}-{}", hex(scope), hex(id)));
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o400
        );
        assert_eq!(fs::read(path).unwrap(), raw);
        assert_eq!(read(&store, scope, &head, kind, reference), Ok(raw));
    }
}

fn reject_version(context: &Context<'_>, kind: &str, raw: &[u8]) {
    let mut old = raw.to_vec();
    old[0] = if raw[0] == 6 { 2 } else { 1 };
    assert_eq!(
        check(context, kind, &old),
        Err(Code::InvalidArgument),
        "{kind}"
    );
}

#[test]
fn empty_f32_settings_raw_exports_and_typed_pages_hash_stored_bytes() {
    let fixture = Fixture::get();
    let context = fixture.context(0);
    let tree = TestTree::new();
    let mut store = ObjectStore::open(&object_root(&tree)).unwrap();
    let scope = scope_key(principal_key("Alice"), &context);
    let settings = publish(&mut store, scope, &context, "Settings", &[]).unwrap();
    assert_eq!(settings.bytes(), 0);
    assert_eq!(settings.id(), h(HashContext::ApiObject, b"\x08Settings"));
    assert_eq!(
        read(&store, scope, &context, "Settings", settings),
        Ok(Vec::new())
    );
    assert_eq!(
        check(&context, "Settings", &[0]),
        Err(Code::InvalidArgument)
    );

    let raw = 1.0f32.to_le_bytes().to_vec();
    let chunk = nacre_store::Chunk::new(raw.clone())
        .unwrap()
        .encode()
        .unwrap();
    let chunk_ref = publish(&mut store, scope, &context, "Chunk", &chunk).unwrap();
    assert_eq!(chunk_ref.id(), h(HashContext::Chunk, &raw));
    assert_ne!(chunk_ref.id(), h(HashContext::Chunk, &chunk));
    assert_eq!(read(&store, scope, &context, "Chunk", chunk_ref), Ok(chunk));
    assert_eq!(check(&context, "Chunk", &raw), Err(Code::InvalidArgument));

    let bytes = vec![123; PART_BYTES as usize + 8];
    let exported = publish(&mut store, scope, &context, "ExportFile", &bytes).unwrap();
    assert_eq!(exported.id(), h(HashContext::ExportFile, &bytes));
    assert_eq!(
        check(&context, "ExportFile", &[]),
        Err(Code::InvalidArgument)
    );
    let file = store
        .verify(
            scope,
            &context,
            owners::codec("ExportFile").unwrap(),
            exported,
        )
        .unwrap();
    let opened = VerifiedObject {
        file,
        reference: exported,
        _scope: PhantomData,
    };
    assert_eq!(opened.read(PART_BYTES as u64, 9), Ok(vec![123; 8]));
    assert_eq!(opened.read(exported.bytes(), 9), Ok(Vec::new()));
    assert_eq!(
        opened.read(exported.bytes() + 1, 9),
        Err(Code::InvalidArgument)
    );
    assert_eq!(opened.read(0, 0), Err(Code::InvalidArgument));
    assert_eq!(opened.read(0, PART_BYTES + 1), Err(Code::InvalidArgument));
    let mut copied = Vec::new();
    opened.copy_to(&mut copied).unwrap();
    assert_eq!(copied, bytes);

    let mut stream = 31u32.to_le_bytes().to_vec();
    stream.extend_from_slice(br#"{"items":[],"next_cursor":null}"#);
    let metric = publish(&mut store, scope, &context, "Page<Metric>", &stream).unwrap();
    let entry = publish(&mut store, scope, &context, "Page<Entry>", &stream).unwrap();
    assert_eq!(
        hex(metric.id()),
        "969b3862953a44550f6f51ecf122654620e1d4fe7b3431b4ffc8914702b55a36"
    );
    assert_ne!(metric.id(), entry.id());
    assert_eq!(
        read(&store, scope, &context, "Page<Metric>", metric),
        Ok(stream.clone())
    );
    stream.extend_from_within(..);
    assert_eq!(
        check(&context, "Page<Metric>", &stream),
        Err(Code::InvalidArgument)
    );
}

fn genesis_export_index(fixture: &Fixture) -> (Manifest, nacre_export::ExportIndex) {
    let release = fixture.release_at(0).unwrap();
    let manifest = Manifest::decode(fixture.record(Stage::Genesis, "Manifest").wire()).unwrap();
    let index = full_f32_index(release, &manifest);
    (manifest, index)
}

pub(in crate::local) fn full_f32_index(
    release: Release,
    manifest: &Manifest,
) -> nacre_export::ExportIndex {
    use nacre_codec::{BoundedBytes, BoundedString, List};
    use nacre_export::{Codec, ExportIndex, File, LayerMap, Row, Slice};
    use nacre_model::FeedForward;

    let config = manifest.config();
    let mapping = config
        .layers
        .iter()
        .chain([&config.mtp])
        .enumerate()
        .map(|(index, layer)| {
            let rows = match &layer.feed_forward {
                FeedForward::Dense { .. } => Vec::new(),
                FeedForward::Moe { slots, .. } => slots
                    .iter()
                    .map(|slot| Row {
                        slot: slot.id,
                        enabled: slot.enabled,
                    })
                    .collect(),
            };
            LayerMap {
                layer: u32::try_from(index).unwrap(),
                bypass: layer.bypass,
                rows: List::new(rows).unwrap(),
            }
        })
        .collect();
    let files = List::new(vec![File {
        path: BoundedString::new("config.json".to_owned()).unwrap(),
        length: 2,
        digest: h(HashContext::ExportFile, b"{}"),
    }])
    .unwrap();
    ExportIndex {
        format: 1,
        release,
        codec: Codec::F32,
        codec_version: BoundedString::new(manifest.format().to_string()).unwrap(),
        settings: BoundedBytes::new(Vec::new()).unwrap(),
        slice: Slice::Full,
        mapping: List::new(mapping).unwrap(),
        files,
    }
}

#[test]
fn export_index_uses_the_pinned_release_and_its_f32_manifest_format() {
    let fixture = Fixture::get();
    let mut context = fixture.context(0);
    let (manifest, mut index) = genesis_export_index(fixture);
    let raw = index.encode_to_vec();
    assert_eq!(check(&context, "ExportIndex", &raw), Err(Code::MissingData));
    context.manifest = Some(&manifest);
    let expected = Reference::declared("ExportIndex", raw.len() as u64, index.id()).unwrap();
    let tree = TestTree::new();
    let root = object_root(&tree);
    let mut store = ObjectStore::open(&root).unwrap();
    let key = scope_key(principal_key("Alice"), &context);
    let mut scope = Scope {
        store: &mut store,
        context,
        key,
    };
    assert_eq!(scope.import(expected, &mut raw.as_slice()), Ok(expected));
    let opened = scope.resolve("ExportIndex", expected).unwrap();
    assert_eq!(opened.read(0, PART_BYTES).unwrap(), raw);
    index.codec_version =
        nacre_codec::BoundedString::new(if manifest.format() == 1 { "2" } else { "1" }.to_owned())
            .unwrap();
    let wrong = index.encode_to_vec();
    assert_eq!(
        scope.publish("ExportIndex", wrong.len() as u64, &mut wrong.as_slice()),
        Err(Code::InvalidArgument)
    );
}

#[test]
fn published_export_index_accepts_only_full_slice() {
    use nacre_export::Slice;

    let fixture = Fixture::get();
    let (manifest, mut index) = genesis_export_index(fixture);
    let context = Context {
        manifest: Some(&manifest),
        ..fixture.context(0)
    };
    assert_eq!(
        check(&context, "ExportIndex", &index.encode_to_vec()),
        Ok(index.id())
    );
    for slice in [
        Slice::Fit { bytes: 1 << 20 },
        Slice::Experts { count: 1 },
        Slice::Domain {
            name: nacre_codec::BoundedString::new("example".to_owned()).unwrap(),
        },
    ] {
        index.slice = slice;
        let raw = index.encode_to_vec();
        assert_eq!(
            check(&context, "ExportIndex", &raw),
            Err(Code::InvalidArgument),
            "{:?}",
            index.slice
        );
    }
}

#[test]
fn stored_export_index_requires_manifest_on_resolution() {
    let fixture = Fixture::get();
    let (manifest, index) = genesis_export_index(fixture);
    let context = Context {
        manifest: Some(&manifest),
        ..fixture.context(0)
    };
    let tree = TestTree::new();
    let mut store = ObjectStore::open(&object_root(&tree)).unwrap();
    let key = scope_key(principal_key("Alice"), &context);
    let raw = index.encode_to_vec();
    let expected = Reference::declared("ExportIndex", raw.len() as u64, index.id()).unwrap();
    assert_eq!(
        publish(&mut store, key, &context, "ExportIndex", &raw),
        Ok(expected)
    );
    let no_manifest = Scope {
        store: &mut store,
        context: fixture.context(0),
        key,
    };
    assert!(matches!(
        no_manifest.resolve("ExportIndex", expected),
        Err(Code::MissingData)
    ));
}

#[test]
fn rev_c17_ledger_owner_ids() {
    use nacre_ledger::{BountyRecord, BountyTerms, LedgerKey, LedgerLeaf};
    let context = Fixture::get().context(0);
    let session = include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../nacre-ledger/tests/fixtures/authority/session-entry.bin"
    ))
    .as_slice();
    let session_key = LedgerKey::Session {
        account: [1; 32],
        key_id: 0,
    };
    LedgerLeaf::decode_exact_for(&session_key, session).unwrap();
    let mut record = BountyRecord {
        depositor: [2; 32],
        creator: [2; 32],
        rate: 1,
        deposit: 0,
        terms: BountyTerms {
            amount: 10,
            test_commitment: [3; 32],
            test_cost_units: 1,
            min_gain: 1,
            open_until: 100,
            reveal_by: 200,
        },
        tags: nacre_codec::List::new(vec![]).unwrap(),
        revealed: false,
        gains: nacre_codec::List::new(vec![]).unwrap(),
    };
    record.deposit = (32 + record.encoded_len() + 2 * (176 + 8)) as u128;
    let bounty = LedgerLeaf::Bounty(Box::new(record))
        .encode_for(&LedgerKey::Bounty([4; 32]))
        .unwrap();
    let tree = TestTree::new();
    let mut store = ObjectStore::open(&object_root(&tree)).unwrap();
    let scope = scope_key(principal_key("Alice"), &context);
    let mut failures = vec![];
    for (name, raw) in [
        ("SessionRecord", session),
        ("BountyRecord", bounty.as_slice()),
    ] {
        let expected = nacre_state::value_hash(raw);
        let got = publish(&mut store, scope, &context, name, raw).unwrap();
        let import = store.install(
            scope,
            &context,
            owners::codec(name).unwrap(),
            raw.len() as u64,
            Some(expected),
            &mut &*raw,
        );
        println!(
            "{name} len={} published={} owner={} import={import:?}",
            raw.len(),
            hex(got.id()),
            hex(expected)
        );
        if got.id() != expected || import != Ok(got) {
            failures.push(name);
        }
    }
    assert!(failures.is_empty(), "wrong ledger IDs for {failures:?}");
}

struct FirstTrial<'a> {
    fixture: &'a Fixture,
    registration_exponent: u64,
}

impl History for FirstTrial<'_> {
    fn release_at(&self, height: u64) -> Result<Release> {
        self.fixture.release_at(height)
    }
    fn header_at(&self, at: At) -> Result<nacre_order::HeaderEnvelope> {
        self.fixture.header_at(at)
    }
    fn transaction_rules(&self, at: At) -> Result<&ParameterTable> {
        self.fixture.transaction_rules(at)
    }
    fn block_height(&self, id: Hash) -> Result<Option<u64>> {
        self.fixture.block_height(id)
    }
    fn training_at(&self, start: u64) -> Result<nacre_order::node::TrainingWire> {
        if start != 1 {
            return Err(Code::MissingData);
        }
        let authority = nacre_ledger::AuthorityPolicy::from_table(&self.fixture.table).unwrap();
        let zero = self.release_at(0)?;
        Ok(nacre_order::node::TrainingWire {
            attempt: nacre_ledger::TrainingAttempt {
                net: nacre_crypto::Net::new(zero.network.id(), zero.fork).unwrap(),
                anchor: zero.block_id,
                start: 1,
                trial: 0,
            },
            edit: nacre_edit::Limits::production().scale_delivery(nacre_edit::DeliveryExponents {
                registration: self.registration_exponent,
                ..Default::default()
            }),
            commitment_bytes: (authority.commit_bytes as u128) << self.registration_exponent,
            authority,
        })
    }
}

#[test]
fn rev_c17_first_registration() {
    let f = Fixture::get();
    let history = FirstTrial {
        fixture: f,
        registration_exponent: 0,
    };
    let at = |height| Context {
        history: &history,
        ..f.context(height)
    };
    let r = f.record(Stage::MainOne, "Commitment");
    let opening = f.record(Stage::MainOne, "Reveal");
    assert_eq!(check(&at(18), "Reveal", opening.wire()), Ok(opening.id()));
    assert_eq!(
        check(&at(0), "Reveal", opening.wire()),
        Err(Code::WrongBranch)
    );
    assert_eq!(check(&at(1), "Commitment", r.wire()), Ok(r.id()));
    let got = check(&at(0), "Commitment", r.wire());
    println!("first commitment {} at genesis {got:?}", hex(r.id()));
    assert_eq!(got, Ok(r.id()));
    for offset in [2, 6, 10, 42, 50] {
        let mut wrong = r.wire().to_vec();
        wrong[offset] ^= 2;
        assert_eq!(check(&at(0), "Commitment", &wrong), Err(Code::WrongBranch));
    }
}

#[test]
fn region_codec_checks_the_owner_byte_limit() {
    let context = Fixture::get().context(0);
    let mut raw = nacre_store::Region {
        tensor_id: 1,
        slot: Some(0),
        axes: vec![nacre_store::Span { lo: 0, hi: 1 }; 3],
    }
    .encode()
    .unwrap();
    assert_eq!(raw.len(), 38);
    assert!(check(&context, "Region", &raw).is_ok());
    raw.push(0);
    let codec = owners::codec("Region").unwrap();
    assert_eq!(codec.check_length(&context, 39), Err(Code::TooLarge));
    assert_eq!(check(&context, "Region", &raw), Err(Code::TooLarge));
}

#[test]
fn scaled_commitment_uses_bounded_reads_through_import_and_resolution() {
    use nacre_edit::Declaration;
    use nacre_rules::admission::CommitmentCore;

    struct BoundedRequests<R>(R);
    impl<R: Read> Read for BoundedRequests<R> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if buf.len() > 32 << 10 {
                return Err(io::Error::other("read buffer exceeds 32 KiB"));
            }
            self.0.read(buf)
        }
    }

    let fixture = Fixture::get();
    let history = FirstTrial {
        fixture,
        registration_exponent: 8,
    };
    let context = Context {
        history: &history,
        ..fixture.context(0)
    };
    let raw = fixture.record(Stage::MainOne, "Commitment").wire();
    let mut reader = Reader::new(raw);
    let wire = history.training_at(1).unwrap();
    let core = CommitmentCore::decode_prefix(&mut reader, |r| {
        Declaration::decode_registration_from(r, &wire.edit).map(|_| ())
    })
    .unwrap();
    // Replace the declaration with a generated stream of AddLayer tags.
    // Registration framing checks the wire here, with admission checked by consensus.
    let change_count = 10 << 20;
    let core_prefix_len = core.wire().len() - core.declaration.len() - 24;
    let mut prefix = raw[..core_prefix_len].to_vec();
    prefix.extend_from_slice(&core.declaration[..11]);
    VarU64(change_count).encode(&mut prefix);
    let mut suffix = vec![0]; // Empty use list.
    let declaration_end = core_prefix_len + core.declaration.len();
    suffix.extend_from_slice(&raw[declaration_end..]);
    let bytes = prefix.len() as u64 + change_count + suffix.len() as u64;
    assert!(bytes > wire.authority.commit_bytes as u64);
    let input = || {
        prefix
            .as_slice()
            .chain(io::repeat(3).take(change_count))
            .chain(suffix.as_slice())
    };
    let mut hasher = nacre_codec::Hasher::new(HashContext::Commit);
    assert_eq!(io::copy(&mut input(), &mut hasher).unwrap(), bytes);
    let reference = Reference::declared("Commitment", bytes, hasher.finalize()).unwrap();
    let tree = TestTree::new();
    let mut store = ObjectStore::open(&object_root(&tree)).unwrap();
    let mut scope = Scope {
        key: scope_key(principal_key("Alice"), &context),
        store: &mut store,
        context,
    };
    assert_eq!(
        scope.import(reference, &mut BoundedRequests(input())),
        Ok(reference)
    );
    let checked = scope.resolve("Commitment", reference).unwrap();
    assert_eq!(checked.read(0, prefix.len() as u32).unwrap(), prefix);
    assert_eq!(
        checked
            .read(bytes - suffix.len() as u64, PART_BYTES)
            .unwrap(),
        suffix
    );
    let mut trailing = input().chain([0].as_slice());
    assert_eq!(
        scope.publish("Commitment", bytes + 1, &mut trailing),
        Err(Code::InvalidArgument)
    );
}

#[test]
fn scoped_store_uses_checked_pins_and_the_authenticated_principal() {
    use nacre_exam::ObjectKey;
    use nacre_order::node::{BlockInput, Check, Coordinator, Select};
    use nacre_rules::{GenesisBundle, PoolCommitments};

    let repo = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let tokenizer_dir = repo.join(".local/inputs/tokenizer");
    if !tokenizer_dir.is_dir() {
        eprintln!("pinned tokenizer files are required for this checked read test");
        return;
    }
    let fixture = Fixture::get();
    let objects = fixture.traces.file(Stage::Genesis);
    let genesis = &fixture.genesis;
    let pool = PoolCommitments::from_raw(
        objects.get("Pool", &genesis.pool).unwrap().wire(),
        objects.get("Suites", &genesis.guards).unwrap().wire(),
    )
    .unwrap();
    let bundle = GenesisBundle::build(
        genesis.network,
        genesis.time_ms,
        nacre_model::Profile::NacreTiny,
        &nacre_replay::live_documents(&repo).unwrap(),
        &fixture.table,
        pool,
    )
    .unwrap();
    let tokenizer = nacre_text::Tokenizer::load(tokenizer_dir).unwrap();
    let source = |key: ObjectKey, max: usize| {
        Ok(objects.get(key.kind.name(), &key.id).map(|record| {
            assert!(record.wire().len() <= max);
            record.wire().to_vec()
        }))
    };
    let archive = TestTree::new();
    let mut node = Coordinator::open(
        &archive.0,
        &bundle,
        &fixture.table,
        tokenizer.into(),
        source,
        vec![],
        Check::Sample,
    )
    .unwrap();
    let tree = TestTree::new();
    let mut store = ObjectStore::open(&object_root(&tree)).unwrap();
    let record = fixture.record(Stage::MainOne, "Commitment");
    let raw = record.wire();
    let reference = Reference::declared("Commitment", raw.len() as u64, record.id()).unwrap();

    let genesis_pin = node.read(Select::Head).unwrap();
    let at = genesis_pin.at();
    assert_eq!(at.block_id, genesis.hash());
    let mut alice = store.scoped("Alice", &genesis_pin, None);
    assert_eq!(alice.import(reference, &mut &*raw), Ok(reference));
    let opened = alice.resolve("Commitment", reference).unwrap();
    assert_eq!(opened.read(0, PART_BYTES).unwrap(), raw);
    assert!(matches!(
        store
            .scoped("Bob", &genesis_pin, None)
            .resolve("Commitment", reference),
        Err(Code::NotFound)
    ));

    let first = fixture.traces.block(Stage::MainOne, 1).unwrap();
    let header = fixture
        .traces
        .get(Stage::MainOne, "BlockHeader", &first.id)
        .unwrap()
        .wire();
    let header_body = BlockHeader::decode_exact(header).unwrap().body_id;
    let body = fixture
        .traces
        .get(Stage::MainOne, "BlockBody", &header_body)
        .unwrap()
        .wire();
    assert_eq!(
        node.stage(BlockInput {
            header: header.to_vec(),
            body: body.to_vec(),
            payloads: Default::default(),
        })
        .unwrap(),
        first.id
    );
    node.follow([]).unwrap();
    let head = node.read(Select::Head).unwrap();
    assert_eq!(head.at().block_id, first.id);
    assert!(matches!(
        store
            .scoped("Alice", &head, None)
            .resolve("Commitment", reference),
        Err(Code::NotFound)
    ));
    let mut head_scope = store.scoped("Alice", &head, None);
    assert_eq!(head_scope.import(reference, &mut &*raw), Ok(reference));
    let reopened = node.read(Select::At(at)).unwrap();
    let genesis_scope = store.scoped("Alice", &reopened, None);
    assert_eq!(
        genesis_scope
            .resolve("Commitment", reference)
            .unwrap()
            .read(0, PART_BYTES)
            .unwrap(),
        raw
    );

    // Both namespaces use the same writer. Reclaiming the Job copy must
    // preserve a general object with the same verified reference.
    let principal = principal_key("Alice");
    let job_key = job_scope(principal, genesis.hash(), at);
    assert!(matches!(
        store.open_job(job_key, reference),
        Err(Code::NotFound)
    ));
    assert_eq!(
        store
            .scoped_job(principal, &reopened)
            .import(reference, &mut &*raw),
        Ok(reference)
    );
    for (principal, pin) in [(principal_key("Bob"), &reopened), (principal, &head)] {
        assert!(matches!(
            store
                .scoped_job(principal, pin)
                .resolve("Commitment", reference),
            Err(Code::NotFound)
        ));
    }
    let root = object_root(&tree);
    assert!(matches!(ObjectStore::open(&root), Err(Code::Busy)));
    drop(store);

    let mut store = ObjectStore::open(&root).unwrap();
    assert_eq!(
        store
            .scoped_job(principal, &reopened)
            .resolve("Commitment", reference)
            .unwrap()
            .read(0, PART_BYTES)
            .unwrap(),
        raw
    );
    store.remove_job(job_key, reference).unwrap();
    store.sync_jobs().unwrap();
    assert!(matches!(
        store.open_job(job_key, reference),
        Err(Code::NotFound)
    ));
    assert_eq!(
        store
            .scoped("Alice", &reopened, None)
            .resolve("Commitment", reference)
            .unwrap()
            .read(0, PART_BYTES)
            .unwrap(),
        raw
    );
}

#[test]
fn object_store_retains_more_than_one_thousand_distinct_files() {
    let tree = TestTree::new();
    let root = object_root(&tree);
    let context = Fixture::get().context(0);
    let key = scope_key(principal_key("Alice"), &context);
    let mut store = ObjectStore::open(&root).unwrap();
    let references: Vec<_> = (0..1025u32)
        .map(|index| {
            let raw = index.to_le_bytes();
            publish(&mut store, key, &context, "ExportFile", &raw).unwrap()
        })
        .collect();
    std::mem::drop(store);
    let store = ObjectStore::open(&root).unwrap();
    for index in [0, 512, 1024] {
        assert_eq!(
            read(&store, key, &context, "ExportFile", references[index]),
            Ok((index as u32).to_le_bytes().to_vec())
        );
    }
}

#[test]
fn item_proofs_are_bounded_across_reopen_and_charge_new_digests_only() {
    // Chain/item-proof cannot fill the node volume.
    let fixture = Fixture::get();
    let tree = TestTree::new();
    let root = object_root(&tree);
    let objects = tree.0.join("local-objects");
    let genesis = fixture.context(0);
    let head = fixture.context(36);
    let proof = fixture.record(Stage::MainTwo, "ItemDispute").wire();
    let bytes = proof.len() as u64;
    let usage = |files, bytes| Some(ProofUsage { files, bytes });

    let mut store = ObjectStore::open(&root).unwrap();
    assert_eq!(store.item_proof_limit, ITEM_PROOF_LIMIT);
    assert_eq!(
        ITEM_PROOF_LIMIT,
        ProofUsage {
            files: 4096,
            bytes: 268_435_456
        }
    );
    // Other object kinds are not proofs.
    let balance = fixture.record(Stage::Genesis, "BalanceProof").wire();
    let scope = proof_scope(BALANCE_PROOF, "other", genesis.genesis).unwrap();
    publish(&mut store, scope, &genesis, "BalanceProof", balance).unwrap();
    store.item_proof_limit = ProofUsage {
        files: 1,
        bytes: 2 * bytes,
    };
    let first = store.publish_item_proof_at("other", &head, proof).unwrap();
    assert_eq!(store.item_proofs.get(), usage(1, bytes));
    // A repeated digest returns its reference without a charge.
    assert_eq!(
        store.publish_item_proof_at("other", &head, proof),
        Ok(first)
    );
    assert_eq!(store.item_proofs.get(), usage(1, bytes));
    drop(store);

    // The count is taken from disk again after a restart.
    let mut store = ObjectStore::open(&root).unwrap();
    store.item_proof_limit = ProofUsage {
        files: 1,
        bytes: 2 * bytes,
    };
    assert_eq!(
        store.publish_item_proof_at("operator", &head, proof),
        Err(Code::LimitExceeded)
    );
    assert_eq!(store.item_proofs.get(), usage(1, bytes));
    let operator = object_name(
        proof_scope(ITEM_DISPUTE, "operator", head.genesis).unwrap(),
        first,
    );
    assert!(!objects.join(&operator).exists());
    // Existing references stay readable at the limit.
    assert_eq!(
        store.publish_item_proof_at("other", &head, proof),
        Ok(first)
    );
    let other = proof_scope(ITEM_DISPUTE, "other", head.genesis).unwrap();
    assert_eq!(
        read(&store, other, &head, "ItemDispute", first).unwrap(),
        proof
    );
    // The byte bound refuses as well, and the exact bound is admitted.
    store.item_proof_limit = ProofUsage {
        files: 2,
        bytes: 2 * bytes - 1,
    };
    assert_eq!(
        store.publish_item_proof_at("operator", &head, proof),
        Err(Code::LimitExceeded)
    );
    store.item_proof_limit = ProofUsage {
        files: 2,
        bytes: 2 * bytes,
    };
    assert_eq!(
        store.publish_item_proof_at("operator", &head, proof),
        Ok(first)
    );
    assert_eq!(store.item_proofs.get(), usage(2, 2 * bytes));
    assert!(objects.join(&operator).exists());
    drop(store);

    // Space freed by the operator is admitted again after reopen.
    fs::remove_file(objects.join(object_name(other, first))).unwrap();
    let mut store = ObjectStore::open(&root).unwrap();
    store.item_proof_limit = ProofUsage {
        files: 2,
        bytes: 2 * bytes,
    };
    assert_eq!(
        store.publish_item_proof_at("other", &head, proof),
        Ok(first)
    );
    assert_eq!(store.item_proofs.get(), usage(2, 2 * bytes));
    // An ItemDispute installed in any other scope, such as an import's, is
    // charged against both bounds when it is new there.
    let imported = scope_key(principal_key("importer"), &head);
    let installed = objects.join(object_name(imported, first));
    assert_eq!(
        publish(&mut store, imported, &head, "ItemDispute", proof),
        Err(Code::LimitExceeded)
    );
    store.item_proof_limit = ProofUsage {
        files: 3,
        bytes: 3 * bytes - 1,
    };
    assert_eq!(
        publish(&mut store, imported, &head, "ItemDispute", proof),
        Err(Code::LimitExceeded)
    );
    assert!(!installed.exists());
    assert_eq!(store.item_proofs.get(), usage(2, 2 * bytes));
    store.item_proof_limit = ProofUsage {
        files: 3,
        bytes: 3 * bytes,
    };
    assert_eq!(
        publish(&mut store, imported, &head, "ItemDispute", proof),
        Ok(first)
    );
    assert!(installed.exists());
    assert_eq!(store.item_proofs.get(), usage(3, 3 * bytes));
    // Its repeat is not charged, and it counts for every later proof.
    assert_eq!(
        publish(&mut store, imported, &head, "ItemDispute", proof),
        Ok(first)
    );
    assert_eq!(
        store.publish_item_proof_at("third", &head, proof),
        Err(Code::LimitExceeded)
    );
    assert_eq!(store.item_proofs.get(), usage(3, 3 * bytes));
}
