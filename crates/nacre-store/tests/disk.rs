use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use nacre_model::{Config, Weights};
use nacre_store::*;

struct Scratch(PathBuf);
impl Scratch {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        #[cfg(not(windows))]
        let parent = std::env::temp_dir();
        #[cfg(windows)]
        let parent = std::env::var_os("NACRE_TEST_STORE_ROOT")
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        loop {
            let path = parent.join(format!(
                "nacre-store-test-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            #[cfg(not(windows))]
            let created = fs::create_dir(&path);
            #[cfg(windows)]
            let created = {
                use nacre_host::windows::files::{Directory, Name};

                Directory::open(&parent)
                    .unwrap()
                    .create_private_child(&Name::native(path.file_name().unwrap()).unwrap())
                    .map(drop)
            };
            match created {
                Ok(()) => return Self(path),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => panic!("{e}"),
            }
        }
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}
fn release(m: &Manifest, height: u64) -> Release {
    Release {
        network: nacre_codec::Network::Devnet,
        fork: 0,
        block_id: [height as u8; 32],
        point: Point {
            height,
            model: m.model_hash(),
        },
    }
}

#[test]
fn reserved_network_cannot_be_published_or_pinned() {
    let scratch = Scratch::new();
    let store = Store::open(&scratch.0).unwrap();
    let manifest = Manifest::genesis(nacre_model::Profile::NacreTiny).unwrap();
    let valid = release(&manifest, 0);
    let build_invalid = || Release::new(0, 0, valid.block_id, valid.point);
    assert!(
        build_invalid()
            .and_then(|release| {
                store.publish(&release, &manifest, |_| {
                    panic!("invalid release reached publication")
                })
            })
            .is_err()
    );
    assert!(
        build_invalid()
            .and_then(|release| {
                store.pin(&release, |_| panic!("invalid release reached pinning"))
            })
            .is_err()
    );
    assert_eq!(store.current().unwrap(), None);
    assert!(!store.manifest_path(manifest.model_hash()).exists());

    store.publish(&valid, &manifest, |_| Ok(())).unwrap();
    assert_eq!(*store.pin(&valid, |_| Ok(())).unwrap().release(), valid);
    let current = scratch.0.join("current");
    for (length, expected) in [
        (RELEASE_BYTES - 1, false),
        (RELEASE_BYTES, true),
        (RELEASE_BYTES + 1, false),
    ] {
        let mut bytes = valid.encode().to_vec();
        bytes.resize(length, 0);
        fs::write(&current, bytes).unwrap();
        let observed = store.current().is_ok_and(|release| release == Some(valid));
        println!("current pointer length={length} bytes expected={expected} observed={observed}");
        assert_eq!(observed, expected);
    }
    let mut damaged = valid.encode();
    damaged[2..6].fill(0);
    fs::write(current, damaged).unwrap();
    assert!(store.current().is_err());
}

#[test]
fn weights_round_trip_and_corruption() {
    let scratch = Scratch::new();
    let store = Store::open(&scratch.0).unwrap();
    let mut weights = Weights::zero(Config::nacre_tiny()).unwrap();
    let genesis = store.ingest(&weights).unwrap();
    assert_eq!(fs::read_dir(scratch.0.join("chunks")).unwrap().count(), 0);
    assert_eq!(store.read_manifest(genesis.model_hash()).unwrap(), genesis);
    assert!(!store.chunk_path(zero_hash(65536).unwrap()).exists());
    let tensor = weights.tensor_mut("embed_tokens.weight").unwrap();
    tensor[0] = f32::from_bits(0x80000000);
    tensor[65535] = f32::from_bits(1);
    tensor[65536] = 1.25;
    weights.tensor_mut("norm.weight").unwrap()[15] = f32::from_bits(0x807fffff);
    let manifest = store.ingest(&weights).unwrap();
    let rebuilt = store.materialize(&manifest).unwrap();
    assert_eq!(rebuilt.config(), weights.config());
    for (a, b) in rebuilt.tensors().iter().zip(weights.tensors()) {
        assert_eq!(a.len(), b.len());
        assert!(a.iter().zip(b).all(|(a, b)| a.to_bits() == b.to_bits()));
    }
    let hash = manifest.tensors()[0].chunks()[0];
    let path = store.chunk_path(hash);
    let data = store.read_field(hash, 65536).unwrap();
    assert_eq!(data[..4], 0x80000000u32.to_le_bytes());
    assert_eq!(data[data.len() - 4..], 1u32.to_le_bytes());
    fs::write(&path, vec![42; data.len()]).unwrap();
    assert!(matches!(store.read_field(hash,65536),Err(Error::Unavailable(d)) if d==hash));
    assert!(store.materialize(&manifest).is_err());
    assert_eq!(store.put_field(&data).unwrap(), hash);
    assert_eq!(store.read_field(hash, 65536).unwrap(), data);
    fs::write(&path, &data[..data.len() - 1]).unwrap();
    assert!(store.read_field(hash, 65536).is_err());
    assert_eq!(store.put_field(&data).unwrap(), hash);
    fs::write(store.manifest_path(manifest.model_hash()), [0]).unwrap();
    assert!(matches!(
        store.read_manifest(manifest.model_hash()),
        Err(Error::Unavailable(_))
    ));
    fs::write(
        store.manifest_path(manifest.model_hash()),
        genesis.encode().unwrap(),
    )
    .unwrap();
    assert!(matches!(
        store.read_manifest(manifest.model_hash()),
        Err(Error::Unavailable(_))
    ));
    store.put_manifest(&manifest).unwrap();
    assert_eq!(
        store.read_manifest(manifest.model_hash()).unwrap(),
        manifest
    );
    assert!(store.transfer_chunk(zero_hash(1).unwrap(), 1).is_err());
}

#[test]
fn patch_install_recovery_and_pinned_previous_version() {
    let scratch = Scratch::new();
    let store = Store::open(scratch.0.join("receiver")).unwrap();
    let remote = Store::open(scratch.0.join("sender")).unwrap();
    let mut w = Weights::zero(Config::nacre_tiny()).unwrap();
    // One nonzero source field survives the patch and may need recovery.
    w.tensor_mut("embed_tokens.weight").unwrap()[65536] = 0.5;
    let source = store.ingest(&w).unwrap();
    remote.ingest(&w).unwrap();
    let a = release(&source, 0);
    store.publish(&a, &source, |_| Ok(())).unwrap();
    let pinned = store.pin(&a, |_| Ok(())).unwrap();
    for name in ["embed_tokens.weight", "norm.weight", "lm_head.weight"] {
        w.tensor_mut(name).unwrap()[0] = 1.0;
    }
    let target = remote.ingest(&w).unwrap();
    let b = release(&target, 1);
    let patch = Patch::build(a, b, &source, target.clone()).unwrap();
    let verified = patch
        .verify(&source, |s, t| {
            assert_eq!((*s, *t), (a, b));
            Ok(())
        })
        .unwrap();
    assert_eq!(patch.missing().len(), 2);
    let unchanged = source.tensors()[0].chunks()[1];
    // An index can be structurally canonical but still claim a digest already
    // in the source. Endpoint verification rejects that extra missing entry.
    let mut extra = patch.missing().to_vec();
    extra.push(unchanged);
    extra.sort();
    let offset = 2 + 2 * RELEASE_BYTES + target.stats().encoded_bytes as usize;
    let mut bytes = patch.encode().unwrap();
    bytes.truncate(offset);
    bytes.push(extra.len() as u8);
    for digest in extra {
        bytes.extend_from_slice(&digest);
    }
    let extra_entry = Patch::decode(&bytes).unwrap();
    assert!(extra_entry.verify(&source, |_, _| Ok(())).is_err());
    // Also cover a target-only chunk whose loose name is already gone
    // when the install acquires its writer lease.
    let cached = patch.missing()[0];
    let bytes = remote.read_field(cached, target.fields()[&cached]).unwrap();
    assert_eq!(store.put_field(&bytes).unwrap(), cached);
    let cached_path = store.chunk_path(cached);
    let cached_pin = fs::File::open(&cached_path).unwrap();
    fs::remove_file(&cached_path).unwrap();
    drop(cached_pin);
    assert!(!cached_path.try_exists().unwrap());

    let path = store.chunk_path(unchanged);
    let mut old_file = fs::File::open(&path).unwrap();
    let unchanged_length = source.fields()[&unchanged];
    let expected = remote.read_field(unchanged, unchanged_length).unwrap();
    fs::remove_file(&path).unwrap();
    assert!(matches!(
        store.read_field(unchanged, unchanged_length),
        Err(Error::Unavailable(digest)) if digest == unchanged
    ));
    assert!(
        store
            .install(&verified, |_, _| Err(Error::Invalid(
                "interrupted transfer"
            )))
            .is_err()
    );
    assert_eq!(store.current().unwrap(), Some(a));
    let preflight = store.preflight_install(&target).unwrap();
    assert_eq!(
        preflight.new_chunk_bytes,
        patch
            .missing()
            .iter()
            .chain(std::iter::once(&unchanged))
            .map(|digest| target.fields()[digest] as u128 * 4)
            .sum::<u128>()
    );
    let mut fetched = Vec::new();
    store
        .install(&verified, |digest, length| {
            fetched.push(digest);
            remote.transfer_chunk(digest, length)
        })
        .unwrap();
    let mut wanted = patch.missing().to_vec();
    wanted.push(unchanged);
    wanted.sort_unstable();
    fetched.sort_unstable();
    assert_eq!(fetched, wanted);
    let mut pinned_bytes = Vec::new();
    std::io::Read::read_to_end(&mut old_file, &mut pinned_bytes).unwrap();
    assert_eq!(pinned_bytes, expected);
    drop(old_file);
    assert_eq!(
        store.read_field(unchanged, unchanged_length).unwrap(),
        expected
    );
    assert_eq!(store.current().unwrap(), Some(b));
    let old = pinned.manifest();
    assert_eq!(old, &source);
    assert_eq!(
        store
            .materialize(old)
            .unwrap()
            .tensor("embed_tokens.weight")
            .unwrap()[0],
        0.0
    );
    let newest = store
        .materialize(&store.read_manifest(b.point.model).unwrap())
        .unwrap();
    assert_eq!(newest.tensor("embed_tokens.weight").unwrap()[0], 1.0);
    assert!(
        store
            .install(&verified, |_, _| panic!("already installed"))
            .is_err()
    );
    let reverse = Patch::build(b, a, &target, source.clone()).unwrap();
    assert!(reverse.missing().is_empty());
    let verified = reverse.verify(&target, |_, _| Ok(())).unwrap();
    store
        .install(&verified, |_, _| panic!("unnecessary transfer"))
        .unwrap();
    assert_eq!(store.current().unwrap(), Some(a));
    // A verified index alone does not permit installing a weight above 03's limit.
    w.tensor_mut("norm.weight").unwrap()[1] = 17.0;
    let invalid = remote.ingest(&w).unwrap();
    let patch = Patch::build(a, release(&invalid, 2), &source, invalid).unwrap();
    let verified = patch.verify(&source, |_, _| Ok(())).unwrap();
    assert!(
        store
            .install(&verified, |d, n| remote.transfer_chunk(d, n))
            .is_err()
    );
    assert_eq!(store.current().unwrap(), Some(a));
}

#[test]
fn resized_rows_removed_slots_and_reordered_content() {
    use nacre_model::{Block, FeedForward};
    let scratch = Scratch::new();
    let store = Store::open(&scratch.0).unwrap();
    let mut config = Config::nacre_tiny();
    if let FeedForward::Moe { slots, .. } = &mut config.layers[1].feed_forward {
        for slot in slots {
            slot.id *= 2;
        }
    }
    let mut weights = Weights::zero(config).unwrap();
    let gate = "layers.1.mlp.gate.weight";
    let bias = "layers.1.mlp.gate.e_score_correction_bias";
    for (i, x) in weights.tensor_mut(gate).unwrap().iter_mut().enumerate() {
        *x = i as f32 / 64.0;
    }
    for (i, x) in weights.tensor_mut(bias).unwrap().iter_mut().enumerate() {
        *x = i as f32 / 8.0;
    }
    weights.tensor_mut("embed_tokens.weight").unwrap()[0] = 1.0;
    weights.tensor_mut("embed_tokens.weight").unwrap()[CHUNK_ELEMENTS] = 2.0;
    let initial = store.ingest(&weights).unwrap();
    let a = release(&initial, 0);
    store.publish(&a, &initial, |_| Ok(())).unwrap();
    weights.allocate_slot(Block::Main(1), 1).unwrap();
    let grown = store.ingest(&weights).unwrap();
    let b = release(&grown, 1);
    let patch = Patch::build(a, b, &initial, grown.clone()).unwrap();
    store
        .install(&patch.verify(&initial, |_, _| Ok(())).unwrap(), |_, _| {
            panic!("target already ingested")
        })
        .unwrap();
    let after = store.materialize(&grown).unwrap();
    let before = store.materialize(&initial).unwrap();
    assert_eq!(
        &after.tensor(gate).unwrap()[..16],
        &before.tensor(gate).unwrap()[..16]
    );
    assert_eq!(&after.tensor(gate).unwrap()[16..32], &[0.0; 16]);
    assert_eq!(
        &after.tensor(gate).unwrap()[32..],
        &before.tensor(gate).unwrap()[16..]
    );
    assert_eq!(after.tensor(bias).unwrap()[1], 0.0);
    assert_eq!(
        &after.tensor(bias).unwrap()[2..],
        &before.tensor(bias).unwrap()[1..]
    );
    assert_eq!(
        transition(after.config(), StructuralChange::Release(Block::Main(1), 1)).unwrap(),
        *before.config()
    );
    let c = release(&initial, 2);
    let patch = Patch::build(b, c, &grown, initial.clone()).unwrap();
    store
        .install(&patch.verify(&grown, |_, _| Ok(())).unwrap(), |_, _| {
            panic!("retained source fields")
        })
        .unwrap();
    assert_eq!(store.current().unwrap(), Some(c));
    assert_eq!(
        store.materialize(&initial).unwrap().tensor(gate),
        before.tensor(gate)
    );
    // A manifest can change while the set of fields stays exactly the same.
    let reordered = Manifest::build(initial.config().clone(), |spec, _, j| {
        let t = initial.tensor(&spec.name).unwrap();
        let j = if spec.name == "embed_tokens.weight" && j <= 1 {
            1 - j
        } else {
            j
        };
        Ok(t.chunks()[j])
    })
    .unwrap();
    let d = release(&reordered, 3);
    let patch = Patch::build(c, d, &initial, reordered.clone()).unwrap();
    assert!(patch.missing().is_empty());
    assert_ne!(d.point.model, c.point.model);
    store
        .install(&patch.verify(&initial, |_, _| Ok(())).unwrap(), |_, _| {
            panic!("same field set")
        })
        .unwrap();
    let w = store.materialize(&reordered).unwrap();
    let embed = w.tensor("embed_tokens.weight").unwrap();
    assert_eq!((embed[0], embed[CHUNK_ELEMENTS]), (2.0, 1.0));
}

#[test]
fn format_two_grow_install_is_retryable_and_rolls_back_to_pinned_old_geometry() {
    use std::sync::Arc;
    let scratch = Scratch::new();
    let local = Store::open(scratch.0.join("local")).unwrap();
    let remote = Store::open(scratch.0.join("remote")).unwrap();
    let mut tile = vec![0; CHUNK_BYTES];
    tile[65280 * 4..65281 * 4].copy_from_slice(&0x8000_0000u32.to_le_bytes());
    let initial = local.put_field(&tile).unwrap();
    remote.put_field(&tile).unwrap();
    let parent = Manifest::build(Config::nacre(), |spec, geometry, j| {
        if spec.name == "embed_tokens.weight" && j == 605 {
            Ok(initial)
        } else {
            zero_hash(geometry.chunk_elements(j)?)
        }
    })
    .unwrap();
    let a = release(&parent, 3);
    local.publish(&a, &parent, |_| Ok(())).unwrap();
    let pin = local.pin(&a, |_| Ok(())).unwrap();
    let plan = StructuralPlan::preflight(
        &parent,
        StructuralChange::Grow(GrowthAxis::Residual, None, 768),
        79_298_816,
    )
    .unwrap();
    let grown = plan
        .materialize(
            &parent,
            |_, _| panic!("extending H must retain old tile digests without reading their bodies"),
            |_| panic!("new tiles and implicit norm padding are zero"),
        )
        .unwrap();
    assert_eq!(
        grown.tensor("embed_tokens.weight").unwrap().chunks()[605],
        initial
    );
    let mut tile = vec![0; CHUNK_BYTES];
    tile[65280 * 4..65281 * 4].copy_from_slice(&1u32.to_le_bytes());
    let appended = remote.put_field(&tile).unwrap();
    let grown = Manifest::build(grown.config().clone(), |spec, _, j| {
        if spec.name == "embed_tokens.weight" && j == 1210 {
            Ok(appended)
        } else {
            Ok(grown.tensor(&spec.name).unwrap().chunks()[j])
        }
    })
    .unwrap();
    let b = release(&grown, 4);
    let patch = Patch::build(a, b, &parent, grown.clone()).unwrap();
    assert_eq!(patch.missing(), [appended]);
    let cap = local.preflight_install(&grown).unwrap();
    assert_eq!(cap.canonical_bytes, 629_212_288 * 4);
    assert_eq!(cap.distinct_chunk_bytes, 2 * CHUNK_BYTES as u128);
    assert_eq!(cap.new_chunk_bytes, CHUNK_BYTES as u128);
    assert_eq!(cap.new_manifest_bytes, 405_462);
    let checked = patch
        .verify(&parent, |from, to| {
            assert_eq!((*from, *to), (a, b));
            Ok(())
        })
        .unwrap();
    assert!(
        local
            .install_with(
                &checked,
                |digest, length| remote.transfer_chunk(digest, length),
                |stage| if stage == InstallStage::ManifestChecked {
                    Err(Error::Invalid("interrupt before release publication"))
                } else {
                    Ok(())
                },
            )
            .is_err()
    );
    let reopened = Store::open(scratch.0.join("local")).unwrap();
    assert_eq!(reopened.current().unwrap(), Some(a));
    reopened
        .install(&checked, |_, _| {
            panic!("verified fields remain after interruption")
        })
        .unwrap();
    assert_eq!(reopened.current().unwrap(), Some(b));
    let old = pin.manifest().tensor("embed_tokens.weight").unwrap();
    let new = grown.tensor("embed_tokens.weight").unwrap();
    let old_index = old.geometry().logical_index(&[255, 256]).unwrap();
    let new_index = new.geometry().logical_index(&[255, 512]).unwrap();
    assert_eq!(old.geometry().locate(old_index).unwrap(), (605, 65280));
    assert_eq!(new.geometry().locate(new_index).unwrap(), (1210, 65280));
    let old_bits = Arc::<[u8]>::from(pin.store().read_field(initial, CHUNK_ELEMENTS).unwrap());
    assert_eq!(old_bits[65280 * 4..65281 * 4], 0x8000_0000u32.to_le_bytes());
    let reverse = Patch::build(b, a, &grown, parent.clone()).unwrap();
    reopened
        .install(&reverse.verify(&grown, |_, _| Ok(())).unwrap(), |_, _| {
            panic!("retained parent")
        })
        .unwrap();
    assert_eq!(reopened.current().unwrap(), Some(a));
    assert_eq!(reopened.read_manifest(b.point.model).unwrap(), grown);
}

#[test]
fn stored_field_length_alignment_and_short_io() {
    let scratch = Scratch::new();
    let store = Store::open(&scratch.0).unwrap();
    for (length, expected) in [
        (3, false),
        (4, true),
        (5, false),
        (CHUNK_BYTES - 4, true),
        (CHUNK_BYTES - 1, false),
        (CHUNK_BYTES, true),
        (CHUNK_BYTES + 1, false),
        (CHUNK_BYTES + 4, false),
    ] {
        let bytes = vec![1; length];
        let stored = store.put_field(&bytes);
        let observed = stored.is_ok();
        println!("raw field length={length} bytes expected={expected} observed={observed}");
        assert_eq!(observed, expected);
        if let Ok(digest) = stored {
            assert_eq!(store.read_field(digest, length / 4).unwrap(), bytes);
        }
    }

    let bytes = [1; 4];
    let digest = store.put_field(&bytes).unwrap();
    let path = store.chunk_path(digest);
    for (length, expected) in [(3, false), (4, true), (5, false)] {
        fs::write(&path, vec![1; length]).unwrap();
        let observed = store.read_field(digest, 1).is_ok();
        println!("stored field length={length} bytes expected={expected} observed={observed}");
        assert_eq!(observed, expected);
    }
    store.put_field(&bytes).unwrap();
    assert_eq!(store.read_field(digest, 1).unwrap(), bytes);

    for (elements, expected) in [
        (0, false),
        (1, true),
        (2, true),
        (CHUNK_ELEMENTS - 1, true),
        (CHUNK_ELEMENTS, true),
        (CHUNK_ELEMENTS + 1, false),
    ] {
        let observed = zero_hash(elements)
            .and_then(|digest| store.read_field(digest, elements))
            .is_ok();
        println!("zero field size={elements} elements expected={expected} observed={observed}");
        assert_eq!(observed, expected);
    }
}
