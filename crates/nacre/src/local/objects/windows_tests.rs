use std::io::Read;

use super::super::journal::storage::{StageWriter, TestTree};
use super::*;
use nacre_host::windows::{commit::Stage, files::Name};

#[test]
fn sealed_one_link_object_keeps_concurrent_pinned_readers() {
    let tree = TestTree::new();
    let data = tree.root();
    let store = ObjectStore::open(&data).unwrap();
    assert!(matches!(ObjectStore::open(&data), Err(Code::Busy)));
    let name = Name::text("verified-object").unwrap();
    let mut stage = Stage::create(store.directory()).unwrap();
    StageWriter::new(&stage).write_all(b"old bytes").unwrap();
    stage.seal().unwrap();
    stage
        .publish_new(store.directory(), &name, &mut |_| Ok(()))
        .unwrap();

    drop(stage);

    let file = windows::open_object(store.directory(), "verified-object").unwrap();
    let other = windows::open_object(store.directory(), "verified-object").unwrap();
    std::thread::scope(|scope| {
        let reading = scope.spawn(|| {
            let mut raw = [0; 9];
            file.read_exact_at(&mut raw, 0).unwrap();
            assert_eq!(&raw, b"old bytes");
        });
        let mut bytes = [0; 5];
        other.read_exact_at(&mut bytes, 4).unwrap();
        assert_eq!(&bytes, b"bytes");
        reading.join().unwrap();
    });
    let mut sequential = file.snapshot();
    let mut raw = [0; 9];
    sequential.read_exact(&mut raw).unwrap();
    assert_eq!(&raw, b"old bytes");

    assert!(windows::remove_object(store.directory(), "verified-object").is_err());
    drop((file, other, store));
    let store = ObjectStore::open(&data).unwrap();
    assert_eq!(
        file_len(&windows::open_object(store.directory(), "verified-object").unwrap()).unwrap(),
        9
    );
    let alias = Name::text("object-alias").unwrap();
    nacre_host::windows::commit::link_sealed(
        store.directory(),
        &name,
        store.directory(),
        &alias,
        |file| {
            assert_eq!(file.length()?, 9);
            Ok(())
        },
        &mut |_| Ok(()),
    )
    .unwrap();
    assert!(windows::open_object(store.directory(), "verified-object").is_err());
    assert!(windows::open_object(store.directory(), "object-alias").is_err());

    let writable = store
        .directory()
        .create_file(&Name::text("mutable").unwrap())
        .unwrap();
    drop(writable);
    assert!(windows::open_object(store.directory(), "mutable").is_err());
}

#[test]
fn abandoned_object_stages_are_cleaned_under_the_writer_lease() {
    let tree = TestTree::new();
    let data = tree.root();
    let dir = data.objects_dir().unwrap();
    let name = Name::text("stage-0123456789abcdef0123456789abcdef").unwrap();
    let staged = dir.create_file(&name).unwrap();
    staged.io().write_all_at(0, b"interrupted").unwrap();
    drop(staged);
    let store = ObjectStore::open(&data).unwrap();
    assert!(store.directory().probe(&name).unwrap().is_none());
}

#[test]
fn native_verified_ranges_accept_one_through_one_mebibyte() {
    let tree = TestTree::new();
    let data = tree.root();
    let store = ObjectStore::open(&data).unwrap();
    let name = Name::text("range-object").unwrap();
    let mut stage = Stage::create(store.directory()).unwrap();
    let bytes = vec![14; PART_BYTES as usize + 1];
    stage.write_at(0, &bytes).unwrap();
    stage.seal().unwrap();
    stage
        .publish_new(store.directory(), &name, &mut |_| Ok(()))
        .unwrap();
    let verified = VerifiedObject {
        file: windows::open_object(store.directory(), "range-object").unwrap(),
        reference: Reference {
            owner: "Blob",
            bytes: bytes.len() as u64,
            id: [0; 32],
        },
        _scope: PhantomData,
    };
    assert_eq!(verified.read(0, 0), Err(Code::InvalidArgument));
    assert_eq!(verified.read(0, 1).unwrap(), bytes[..1]);
    assert_eq!(verified.read(1, PART_BYTES).unwrap(), bytes[1..]);
    assert_eq!(verified.read(0, PART_BYTES + 1), Err(Code::InvalidArgument));
    assert!(verified.read(bytes.len() as u64, 1).unwrap().is_empty());
    assert_eq!(
        verified.read(bytes.len() as u64 + 1, 1),
        Err(Code::InvalidArgument)
    );
}

#[test]
fn item_proof_usage_counts_only_item_dispute_objects_from_the_enumeration() {
    // On Windows, count the item-proof files from the NTFS enumeration.
    let tree = TestTree::new();
    let data = tree.root();
    let store = ObjectStore::open(&data).unwrap();
    assert_eq!(
        ProofUsage::scan(store.directory()).unwrap(),
        ProofUsage::default()
    );
    let scope = "ab".repeat(32);
    let id = |byte: u8| format!("{byte:02x}").repeat(32);
    let objects = [
        (format!("{scope}-{ITEM_DISPUTE}-{}", id(1)), 7),
        (format!("{scope}-{ITEM_DISPUTE}-{}", id(2)), 11),
        // Another kind, a short ID and a different spelling are not proofs.
        (format!("{scope}-{BALANCE_PROOF}-{}", id(3)), 13),
        (format!("{scope}-{ITEM_DISPUTE}-{}", "cd"), 17),
        (format!("{scope}-itemdispute-{}", id(4)), 19),
    ];
    for (name, bytes) in &objects {
        let mut stage = Stage::create(store.directory()).unwrap();
        StageWriter::new(&stage)
            .write_all(&vec![1; *bytes])
            .unwrap();
        stage.seal().unwrap();
        stage
            .publish_new(store.directory(), &Name::text(name).unwrap(), &mut |_| {
                Ok(())
            })
            .unwrap();
    }
    assert_eq!(
        ProofUsage::scan(store.directory()).unwrap(),
        ProofUsage {
            files: 2,
            bytes: 18,
        }
    );
    assert_eq!(ITEM_PROOF_LIMIT.files, 4096);
    assert_eq!(ITEM_PROOF_LIMIT.bytes, 256 << 20);
}
