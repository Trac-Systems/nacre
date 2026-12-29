use super::*;
use nacre_model::Block;
use nacre_scorer::{QuantizedWeights, Scorer};
use nacre_store::{CHUNK_ELEMENTS, InstallStage, Patch, WriteStage};
use std::{collections::BTreeMap, time::Instant};

fn next_release(source: &Release, target: &Manifest) -> Release {
    Release {
        block_id: [0xa1; 32],
        point: Point {
            height: source.point.height + 1,
            model: target.model_hash(),
        },
        ..*source
    }
}

fn authenticate(expected: &Release, actual: &Release) -> nacre_store::Result<()> {
    if actual != expected {
        return Err(nacre_store::Error::Invalid(
            "unexpected authenticated fixture endpoint",
        ));
    }
    Ok(())
}

fn compare_releases(source: &PinnedVersion, imported: &PinnedVersion) {
    assert_eq!(source.release(), imported.release());
    assert_eq!(
        source.manifest().encode().unwrap(),
        imported.manifest().encode().unwrap()
    );
    for (&digest, &elements) in source.manifest().fields() {
        assert_eq!(
            source.store().read_field(digest, elements).unwrap(),
            imported.store().read_field(digest, elements).unwrap(),
            "field {}",
            hex(&digest)
        );
    }
}

fn same_snapshot(a: &QuantizedWeights, b: &QuantizedWeights, manifest: &Manifest) {
    assert_eq!(a.model_hash(), manifest.model_hash());
    assert_eq!(b.model_hash(), manifest.model_hash());
    assert_eq!(a.config(), b.config());
    for tensor in manifest.tensors() {
        let a = a.blocks(tensor.name()).unwrap();
        let b = b.blocks(tensor.name()).unwrap();
        assert_eq!(a.len(), b.len());
        for (a, b) in a.iter().zip(b) {
            assert_eq!(a.key(), b.key());
            assert_eq!(a.codes(), b.codes());
            assert_eq!(a.scales(), b.scales());
        }
    }
}

fn compare_exports(a: &Path, b: &Path, index: &ExportIndex) {
    assert_eq!(read_index(a).unwrap(), *index);
    assert_eq!(read_index(b).unwrap(), *index);
    verify_files(a, index).unwrap();
    verify_files(b, index).unwrap();
    for path in index
        .files
        .as_slice()
        .iter()
        .map(|record| record.path.as_str())
        .chain([index.filename()])
    {
        assert_eq!(
            fs::read(a.join(path)).unwrap(),
            fs::read(b.join(path)).unwrap(),
            "file {path}"
        );
    }
}

const GATE: &str = "layers.1.mlp.gate.weight";
const BIAS: &str = "layers.1.mlp.gate.e_score_correction_bias";
const RESHAPED: &str = "layers.0.mlp.gate_proj.weight";

fn slots(config: &Config) -> &[ExpertSlot] {
    let FeedForward::Moe { slots, .. } = &config.layers[1].feed_forward else {
        unreachable!()
    };
    slots
}

fn structural_fixture() -> (Weights, Weights) {
    let mut config = Config::nacre_tiny();
    config.layers[0].feed_forward = FeedForward::Dense { width: 4096 };
    let FeedForward::Moe {
        slots: source_slots,
        ..
    } = &mut config.layers[1].feed_forward
    else {
        unreachable!()
    };
    for slot in source_slots {
        slot.id *= 2;
        slot.enabled = slot.id != 20;
    }
    let mut source = nonzero(config);
    let embedding = source.tensor_mut("embed_tokens.weight").unwrap();
    embedding[0] = -0.0;
    embedding[1] = f32::from_bits(1);
    embedding[2] = f32::from_bits(0x807f_ffff);
    embedding.copy_within(..CHUNK_ELEMENTS, CHUNK_ELEMENTS);
    let repeated = embedding[..CHUNK_ELEMENTS].to_vec();
    source.tensor_mut("lm_head.weight").unwrap()[..CHUNK_ELEMENTS].copy_from_slice(&repeated);

    let mut config = source.config().clone();
    let FeedForward::Moe {
        slots: target_slots,
        ..
    } = &mut config.layers[1].feed_forward
    else {
        unreachable!()
    };
    target_slots.retain(|slot| slot.id != 20);
    target_slots
        .iter_mut()
        .find(|slot| slot.id == 4)
        .unwrap()
        .enabled = false;
    target_slots.extend([
        ExpertSlot {
            id: 1,
            enabled: false,
        },
        ExpertSlot {
            id: 3,
            enabled: false,
        },
    ]);
    target_slots.sort_by_key(|slot| slot.id);
    let mut target = Weights::zero(config).unwrap();
    for spec in source.table() {
        if matches!(spec.name.as_str(), GATE | BIAS) {
            continue;
        }
        if let Some(values) = target.tensor_mut(&spec.name) {
            values.copy_from_slice(source.tensor(&spec.name).unwrap());
        }
    }
    let target_slots = slots(target.config()).to_vec();
    for (row, slot) in target_slots.iter().enumerate() {
        if let Some(old_row) = slots(source.config())
            .iter()
            .position(|old| old.id == slot.id)
        {
            target.tensor_mut(GATE).unwrap()[row * 16..(row + 1) * 16]
                .copy_from_slice(&source.tensor(GATE).unwrap()[old_row * 16..(old_row + 1) * 16]);
            target.tensor_mut(BIAS).unwrap()[row] = source.tensor(BIAS).unwrap()[old_row];
        }
    }
    target.grow_intermediate(Block::Main(0), 4112).unwrap();
    let embedding = target.tensor_mut("embed_tokens.weight").unwrap();
    embedding[0] = 0.125;
    embedding[CHUNK_ELEMENTS] = 0.125;
    (source, target)
}

#[test]
fn one_authenticated_patch_pins_readers_and_rebuilds_both_derivatives_and_scorer() {
    let tokenizers = tokenizer_dir().expect("G01 pinned tokenizer test inputs");
    let scratch = Scratch::new();
    let (a_weights, b_weights) = structural_fixture();
    let a = pin(&scratch, &a_weights);
    let receiver = a.store();
    let remote = Store::open(scratch.join("remote")).unwrap();
    let target = remote.ingest(&b_weights).unwrap();
    let b_release = next_release(a.release(), &target);
    let patch = Patch::build(*a.release(), b_release, a.manifest(), target).unwrap();
    let verified = patch
        .verify(a.manifest(), |source, target| {
            authenticate(a.release(), source)?;
            authenticate(&b_release, target)
        })
        .unwrap();
    assert!(
        patch
            .verify(a.manifest(), |_, _| Err(nacre_store::Error::Invalid(
                "wrong branch"
            )))
            .is_err()
    );
    assert!(
        receiver
            .pin(a.release(), |_| Err(nacre_store::Error::Invalid(
                "untrusted release"
            )))
            .is_err()
    );
    let a_embed = a.manifest().tensor("embed_tokens.weight").unwrap();
    let b_embed = patch.manifest().tensor("embed_tokens.weight").unwrap();
    assert_eq!(a_embed.chunks()[0], a_embed.chunks()[1]);
    assert_eq!(
        a_embed.chunks()[0],
        a.manifest().tensor("lm_head.weight").unwrap().chunks()[0]
    );
    assert_eq!(b_embed.chunks()[0], b_embed.chunks()[1]);
    assert_eq!(
        patch
            .missing()
            .iter()
            .filter(|&&hash| hash == b_embed.chunks()[0])
            .count(),
        1
    );

    let capacity = receiver.preflight_install(patch.manifest()).unwrap();
    assert_eq!(capacity.new_chunk_bytes, patch.raw_bytes());
    assert_eq!(
        capacity.new_manifest_bytes,
        patch.manifest().stats().encoded_bytes
    );
    assert!(
        capacity
            .check_free_bytes(capacity.peak_extra_bytes() - 1)
            .is_err()
    );
    let old_scorer = Scorer::from_pinned(&a).unwrap();
    let mut old_session = old_scorer.session().unwrap();
    let mut old_draft = old_scorer.draft_session();
    let hidden = old_session.push_hidden(1).unwrap();
    let draft_hidden = old_draft.push_hidden(&hidden, 2).unwrap();

    let options = |codec| ExportOptions {
        codec,
        shard_payload_bytes: 64 * 1024,
        object_limit: ObjectLimit::INITIAL,
    };
    let source_f32 = scratch.join("old-f32");
    // Install while an exporter is holding the old pin. Its remaining writes
    // must use the exact old immutable chunks and manifest, regardless of head.
    let mut switched = false;
    let source_index = export_with(&source_f32, &a, &tokenizers, options(Codec::F32), |stage| {
        if let ExportStage::File(name, FileStage::Synced) = stage
            && name.ends_with(".safetensors")
            && !switched
        {
            receiver.install(&verified, |digest, length| {
                remote.transfer_chunk(digest, length)
            })?;
            switched = true;
        }
        Ok(())
    })
    .unwrap();
    assert!(switched);
    assert_eq!(receiver.current().unwrap(), Some(b_release));
    let old_clean = scratch.join("old-clean");
    let old_clean_index = export(&old_clean, &a, &tokenizers, options(Codec::F32)).unwrap();
    assert_eq!(source_index, old_clean_index);
    compare_exports(&source_f32, &old_clean, &source_index);
    same_bits(
        &a_weights,
        &readback(&source_f32, a.release()).unwrap().weights,
    );
    assert_eq!(old_session.model_hash(), a.release().point.model);
    assert_eq!(old_draft.model_hash(), a.release().point.model);
    // A completely rebuilt old scorer, created *after* the installation,
    // supplies the independent pinned-prefix reference.
    let old_clean_scorer = Scorer::from_pinned(&a).unwrap();
    let mut control = old_clean_scorer.session().unwrap();
    let mut draft_control = old_clean_scorer.draft_session();
    assert_eq!(hidden, control.push_hidden(1).unwrap());
    assert_eq!(draft_hidden, draft_control.push_hidden(&hidden, 2).unwrap());
    let next_hidden = old_session.push_hidden(2).unwrap();
    assert_eq!(next_hidden, control.push_hidden(2).unwrap());
    assert_eq!(
        old_session.logits_for(&next_hidden).unwrap(),
        control.logits_for(&next_hidden).unwrap()
    );
    assert_eq!(
        old_draft.push_hidden(&next_hidden, 3).unwrap(),
        draft_control.push_hidden(&next_hidden, 3).unwrap()
    );

    let b = receiver
        .pin(&b_release, |actual| authenticate(&b_release, actual))
        .unwrap();
    let increment = old_scorer.requantize(receiver, &verified).unwrap();
    let clean = Scorer::from_pinned(&b).unwrap();
    same_snapshot(
        increment.quantized_weights(),
        clean.quantized_weights(),
        b.manifest(),
    );
    let old_block = &old_scorer.quantized_weights().blocks(RESHAPED).unwrap()[0];
    let new_block = &increment.quantized_weights().blocks(RESHAPED).unwrap()[0];
    assert_eq!(
        old_block.key().digest,
        new_block.key().digest,
        "same digest survived reshape"
    );
    assert_ne!(old_block.key().shape, new_block.key().shape);
    assert_ne!(old_block.key(), new_block.key());
    assert!(!std::ptr::eq(old_block.codes(), new_block.codes()));
    assert!(!std::ptr::eq(old_block.scales(), new_block.scales()));
    let old_head = &old_scorer
        .quantized_weights()
        .blocks("lm_head.weight")
        .unwrap()[0];
    let new_head = &increment
        .quantized_weights()
        .blocks("lm_head.weight")
        .unwrap()[0];
    assert!(std::ptr::eq(old_head.codes(), new_head.codes()));
    assert!(std::ptr::eq(old_head.scales(), new_head.scales()));
    assert_eq!(
        increment.session().unwrap().model_hash(),
        b_release.point.model
    );
    assert_eq!(
        increment.session().unwrap().push_hidden(1).unwrap(),
        clean.session().unwrap().push_hidden(1).unwrap()
    );
    let sequence = nacre_scorer::Sequence {
        ids: vec![1, 2],
        first: 1,
    };
    assert_eq!(
        increment.score(std::slice::from_ref(&sequence)).unwrap(),
        clean.score(std::slice::from_ref(&sequence)).unwrap()
    );

    for (codec, label) in [(Codec::F32, "f32"), (Codec::Fp8, "fp8")] {
        let (source, previous) = if codec == Codec::F32 {
            (source_f32.clone(), source_index.clone())
        } else {
            let source = scratch.join("old-fp8");
            let previous = export(&source, &a, &tokenizers, options(codec)).unwrap();
            (source, previous)
        };
        let updated = scratch.join(&format!("updated-{label}"));
        let rebuilt = scratch.join(&format!("clean-{label}"));
        let mut linked = BTreeSet::new();
        let mut written = BTreeSet::new();
        let mut capacity = None;
        let index = reexport_with(
            &updated,
            &source,
            &previous,
            &b,
            &verified,
            ObjectLimit::INITIAL,
            |stage| {
                if let ExportStage::Preflight(budget) = stage {
                    assert!(
                        budget
                            .check_free_bytes(budget.peak_extra_bytes - 1)
                            .is_err()
                    );
                    capacity = Some(budget);
                }
                if let ExportStage::File(name, state) = stage
                    && name.ends_with(".safetensors")
                {
                    match state {
                        FileStage::Linked => {
                            linked.insert(name.to_owned());
                        }
                        FileStage::Written => {
                            written.insert(name.to_owned());
                        }
                        _ => {}
                    }
                }
                Ok(())
            },
        )
        .unwrap();
        let clean_index = export(&rebuilt, &b, &tokenizers, options(codec)).unwrap();
        assert_eq!(index, clean_index);
        let capacity = capacity.unwrap();
        assert_eq!(
            capacity.export_bytes,
            index
                .files
                .as_slice()
                .iter()
                .map(|file| u128::from(file.length))
                .sum::<u128>()
                + index.encoded_len()
        );
        assert!(capacity.reusable_file_bytes > 0);
        assert_eq!(capacity.peak_extra_bytes, capacity.export_bytes);
        let available = capacity.export_bytes - 1;
        assert!(capacity.check_free_bytes(available).is_err());
        compare_exports(&updated, &rebuilt, &index);
        verify_files(&source, &previous).unwrap();
        assert!(!linked.is_empty() && !written.is_empty());
        assert!(linked.is_disjoint(&written));
        let map = shard::tensor_index_map(&fs::read(updated.join(TENSOR_INDEX_FILE)).unwrap());
        assert!(linked.contains(&map["lm_head.weight"]));
        assert!(written.contains(&map["model.language_model.embed_tokens.weight"]));
        assert_eq!(index.mapping.as_slice()[1].rows.as_slice().len(), 13);
        assert!(
            index.mapping.as_slice()[1]
                .rows
                .as_slice()
                .iter()
                .all(|row| row.slot != 20)
        );
        assert!(
            !index.mapping.as_slice()[1]
                .rows
                .as_slice()
                .iter()
                .find(|row| row.slot == 4)
                .unwrap()
                .enabled
        );
        assert_eq!(index.filename(), LOCAL_INDEX_FILE);
        assert!(index.validate().is_err());
        assert!(ExportIndex::decode_exact(&index.encode_to_vec()).is_err());
        if codec == Codec::F32 {
            let imported = Store::open(scratch.join("imported")).unwrap();
            imported
                .publish(a.release(), &imported.ingest(&a_weights).unwrap(), |_| {
                    Ok(())
                })
                .unwrap();
            let old = imported.pin(a.release(), |_| Ok(())).unwrap();
            assert!(
                import_f32(
                    &updated,
                    &imported,
                    a.release(),
                    ObjectLimit::INITIAL,
                    |_| Ok(())
                )
                .is_err()
            );
            let same_model_wrong_block = Release {
                block_id: [0xff; 32],
                ..b_release
            };
            assert!(
                import_f32(
                    &updated,
                    &imported,
                    &same_model_wrong_block,
                    ObjectLimit::INITIAL,
                    |_| Ok(())
                )
                .is_err()
            );
            assert!(
                import_f32(
                    &updated,
                    &imported,
                    &b_release,
                    ObjectLimit::INITIAL,
                    |_| Err(nacre_store::Error::Invalid("wrong header"))
                )
                .is_err()
            );
            assert_eq!(imported.current().unwrap(), Some(*a.release()));
            let prior_files = file_hashes(&scratch.join("imported"));
            assert!(
                import_f32_with(
                    &updated,
                    &imported,
                    &b_release,
                    ObjectLimit::INITIAL,
                    |_| Ok(()),
                    |capacity| {
                        capacity.check_free_bytes(capacity.peak_extra_bytes() - 1)?;
                        Ok(())
                    }
                )
                .is_err()
            );
            assert_eq!(file_hashes(&scratch.join("imported")), prior_files);
            // Corrupt the late vocabulary shard and rehash its raw derivative
            // record. The authenticated canonical manifest still rejects it
            // after earlier target fields have already been reconstructed.
            let head_name = &map["lm_head.weight"];
            // The incremental shard is hard-linked to the old export, so use
            // the independent clean folder for this deliberate corruption.
            let head_path = rebuilt.join(head_name);
            let bytes = fs::read(&head_path).unwrap();
            let mut corrupted = bytes.clone();
            *corrupted.last_mut().unwrap() ^= 1;
            fs::write(&head_path, corrupted).unwrap();
            rewrite_file_record(&rebuilt, &index, head_name);
            assert!(
                import_f32(
                    &rebuilt,
                    &imported,
                    &b_release,
                    ObjectLimit::INITIAL,
                    |_| Ok(())
                )
                .is_err()
            );
            assert_eq!(imported.current().unwrap(), Some(*a.release()));
            assert_eq!(
                old.store()
                    .pin(old.release(), |_| Ok(()))
                    .unwrap()
                    .manifest(),
                a.manifest()
            );
            fs::write(&head_path, bytes).unwrap();
            fs::write(rebuilt.join(index.filename()), index.encode_to_vec()).unwrap();
            let imported = Store::open(scratch.join("imported")).unwrap();

            assert_eq!(
                import_f32(
                    &updated,
                    &imported,
                    &b_release,
                    ObjectLimit::INITIAL,
                    |actual| authenticate(&b_release, actual)
                )
                .unwrap(),
                index
            );
            let imported_pin = imported.pin(&b_release, |_| Ok(())).unwrap();
            assert_eq!(imported.current().unwrap(), receiver.current().unwrap());
            compare_releases(&b, &imported_pin);
            compare_releases(&a, &imported.pin(a.release(), |_| Ok(())).unwrap());
            same_bits(
                &b_weights,
                &imported.materialize(imported_pin.manifest()).unwrap(),
            );
            same_bits(&a_weights, &imported.materialize(old.manifest()).unwrap());
            same_snapshot(
                &QuantizedWeights::from_store(&imported, imported_pin.manifest()).unwrap(),
                increment.quantized_weights(),
                b.manifest(),
            );
        } else {
            assert!(
                import_f32(
                    &updated,
                    receiver,
                    &b_release,
                    ObjectLimit::INITIAL,
                    |_| Ok(())
                )
                .is_err()
            );
            assert!(!updated.join(INDEX_FILE).exists());
        }
    }
    // The published F32 export uses the fixed v1 variant with empty settings.
    let published = scratch.join("published-f32");
    let index = export(&published, &b, &tokenizers, ExportOptions::new(Codec::F32)).unwrap();
    assert!(index.is_published());
    assert_eq!(index.codec_version.as_str(), "1");
    assert!(index.settings.as_slice().is_empty());
    assert_eq!(
        ExportIndex::decode_exact(&fs::read(published.join(INDEX_FILE)).unwrap()).unwrap(),
        index
    );
    same_bits(
        &b_weights,
        &readback(&published, &b_release).unwrap().weights,
    );
    let old_published = scratch.join("old-published-f32");
    let previous = export(
        &old_published,
        &a,
        &tokenizers,
        ExportOptions::new(Codec::F32),
    )
    .unwrap();
    let updated_published = scratch.join("updated-published-f32");
    assert_eq!(
        reexport(
            &updated_published,
            &old_published,
            &previous,
            &b,
            &verified,
            ObjectLimit::INITIAL
        )
        .unwrap(),
        index
    );
    compare_exports(&updated_published, &published, &index);
}

fn sparse_fixture(scratch: &Scratch) -> (PinnedVersion, Store, Patch) {
    let mut weights = Weights::zero(Config::nacre_tiny()).unwrap();
    weights.tensor_mut("embed_tokens.weight").unwrap()[1] = 1.0;
    weights.tensor_mut("embed_tokens.weight").unwrap()[CHUNK_ELEMENTS + 1] = -1.0;
    let source = pin(scratch, &weights);
    let remote = Store::open(scratch.join("remote")).unwrap();
    weights.tensor_mut("norm.weight").unwrap()[0] = -0.0;
    weights.tensor_mut("norm.weight").unwrap()[1] = f32::from_bits(1);
    let target = remote.ingest(&weights).unwrap();
    let release = next_release(source.release(), &target);
    let patch = Patch::build(*source.release(), release, source.manifest(), target).unwrap();
    (source, remote, patch)
}

#[test]
fn f32_roundtrip_patch_installed_release_after_reopen() {
    let tokenizers = tokenizer_dir().expect("G01 pinned tokenizer test inputs");
    let scratch = Scratch::new();
    let imported_path = scratch.join("imported");
    let target_release = {
        let (source, remote, patch) = sparse_fixture(&scratch);
        let target_release = *patch.target();
        let verified = patch
            .verify(source.manifest(), |actual_source, actual_target| {
                authenticate(source.release(), actual_source)?;
                authenticate(&target_release, actual_target)
            })
            .unwrap();
        let store = source.store();
        store
            .install(&verified, |digest, elements| {
                remote.transfer_chunk(digest, elements)
            })
            .unwrap();
        let target = store
            .pin(&target_release, |actual| {
                authenticate(&target_release, actual)
            })
            .unwrap();
        let folder = scratch.join("f32");
        let clean = scratch.join("clean");
        let previous_folder = scratch.join("previous");
        let options = ExportOptions::new(Codec::F32);
        let previous = export(&previous_folder, &source, &tokenizers, options).unwrap();
        let incremental = reexport(
            &folder,
            &previous_folder,
            &previous,
            &target,
            &verified,
            options.object_limit,
        )
        .unwrap();
        let clean_target = remote
            .pin(&target_release, |actual| {
                authenticate(&target_release, actual)
            })
            .unwrap();
        assert_eq!(
            incremental,
            export(&clean, &clean_target, &tokenizers, options).unwrap()
        );
        compare_exports(&folder, &clean, &incremental);
        let imported = Store::open(&imported_path).unwrap();
        import_f32(
            &folder,
            &imported,
            &target_release,
            ObjectLimit::INITIAL,
            |actual| authenticate(&target_release, actual),
        )
        .unwrap();
        target_release
    };

    let source = Store::open(scratch.join("source-store")).unwrap();
    let imported = Store::open(&imported_path).unwrap();
    assert_eq!(source.current().unwrap(), Some(target_release));
    assert_eq!(imported.current().unwrap(), Some(target_release));
    let pin = |store: &Store| {
        store
            .pin(&target_release, |actual| {
                authenticate(&target_release, actual)
            })
            .unwrap()
    };
    compare_releases(&pin(&source), &pin(&imported));
}

#[test]
fn same_field_set_reorder_only_rewrites_affected_shard() {
    let tokenizers = tokenizer_dir().expect("G01 pinned tokenizer test inputs");
    let scratch = Scratch::new();
    let (source, _, _) = sparse_fixture(&scratch);
    let target = Manifest::build(source.manifest().config().clone(), |spec, _, j| {
        let chunk = if spec.name == "embed_tokens.weight" && j < 2 {
            1 - j
        } else {
            j
        };
        Ok(source.manifest().tensor(&spec.name).unwrap().chunks()[chunk])
    })
    .unwrap();
    let target_release = next_release(source.release(), &target);
    let patch = Patch::build(*source.release(), target_release, source.manifest(), target).unwrap();
    assert!(patch.missing().is_empty());
    let verified = patch.verify(source.manifest(), |_, _| Ok(())).unwrap();
    source
        .store()
        .install(&verified, |_, _| panic!("no transfers"))
        .unwrap();
    let target = source.store().pin(&target_release, |_| Ok(())).unwrap();
    let scorer = Scorer::from_pinned(&source).unwrap();
    let increment = scorer.requantize(source.store(), &verified).unwrap();
    let full = Scorer::from_pinned(&target).unwrap();
    same_snapshot(
        increment.quantized_weights(),
        full.quantized_weights(),
        target.manifest(),
    );
    for codec in [Codec::F32, Codec::Fp8] {
        let token = if codec == Codec::F32 { "f32" } else { "fp8" };
        let old = scratch.join(&format!("old-{token}"));
        let new = scratch.join(&format!("new-{token}"));
        let clean = scratch.join(&format!("clean-{token}"));
        let previous = export(&old, &source, &tokenizers, options(codec)).unwrap();
        let mut linked = BTreeSet::new();
        let mut written = BTreeSet::new();
        let index = reexport_with(
            &new,
            &old,
            &previous,
            &target,
            &verified,
            ObjectLimit::INITIAL,
            |stage| {
                if let ExportStage::File(name, FileStage::Linked) = stage
                    && name.ends_with(".safetensors")
                {
                    linked.insert(name.to_owned());
                }
                if let ExportStage::File(name, FileStage::Written) = stage
                    && name.ends_with(".safetensors")
                {
                    written.insert(name.to_owned());
                }
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(
            index,
            export(&clean, &target, &tokenizers, options(codec)).unwrap()
        );
        compare_exports(&new, &clean, &index);
        let map = shard::tensor_index_map(&fs::read(new.join(TENSOR_INDEX_FILE)).unwrap());
        assert_eq!(
            written,
            BTreeSet::from([map["model.language_model.embed_tokens.weight"].clone()])
        );
        for record in previous
            .files
            .as_slice()
            .iter()
            .filter(|record| record.path.as_str().ends_with(".safetensors"))
        {
            let name = record.path.as_str();
            let updated = folder::record(&index, name).unwrap();
            assert_eq!(linked.contains(name), updated.digest == record.digest);
            assert_eq!(
                linked.contains(name),
                same_file(&old.join(name), &new.join(name))
            );
        }
    }
}

#[cfg(unix)]
fn same_file(a: &Path, b: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;

    let (a, b) = (fs::metadata(a).unwrap(), fs::metadata(b).unwrap());
    (a.dev(), a.ino()) == (b.dev(), b.ino())
}

#[cfg(windows)]
fn same_file(a: &Path, b: &Path) -> bool {
    use nacre_host::windows::capacity::file_identity;
    use std::os::windows::io::AsHandle;

    let a = fs::File::open(a).unwrap();
    let b = fs::File::open(b).unwrap();
    file_identity(a.as_handle()).unwrap() == file_identity(b.as_handle()).unwrap()
}

fn file_hashes(root: &Path) -> BTreeMap<PathBuf, (u64, nacre_codec::Hash)> {
    let mut files = BTreeMap::new();
    let mut pending = vec![root.to_path_buf()];
    while let Some(dir) = pending.pop() {
        for entry in fs::read_dir(dir).unwrap() {
            let entry = entry.unwrap();
            if entry.file_type().unwrap().is_dir() {
                pending.push(entry.path());
            } else {
                let (hash, length) = nacre_codec::h_reader(
                    nacre_codec::HashContext::ExportFile,
                    fs::File::open(entry.path()).unwrap(),
                )
                .unwrap();
                files.insert(
                    entry.path().strip_prefix(root).unwrap().to_path_buf(),
                    (length, hash),
                );
            }
        }
    }
    files
}

#[cfg(windows)]
fn install_files_after_segment_retry(
    clean: &BTreeMap<PathBuf, (u64, nacre_codec::Hash)>,
) -> BTreeMap<PathBuf, (u64, nacre_codec::Hash)> {
    let segments = Path::new("segments");
    // The fixture creates loose source chunks and one install segment. A
    // pre-intent cut retains the segment's redo workspace, reserving its ID.
    let mut payloads = clean.iter().filter(|(path, _)| {
        path.parent() == Some(segments)
            && !path
                .file_name()
                .unwrap()
                .as_encoded_bytes()
                .starts_with(b".")
    });
    let (path, &bytes) = payloads.next().expect("clean install segment");
    assert!(payloads.next().is_none());
    let name = path.file_name().unwrap().to_str().unwrap();
    let (sequence, fingerprint) = name.split_once('-').unwrap();
    let next = u64::from_str_radix(sequence, 16).unwrap() + 1;
    let next_name = format!("{next:016x}-{fingerprint}");
    let workspace = segments.join(format!("redo-{name}"));
    let next_workspace = segments.join(format!("redo-{next_name}"));
    let mut expected = clean.clone();
    expected.remove(path);
    expected.insert(segments.join(next_name), bytes);
    for (path, &bytes) in clean {
        if let Ok(relative) = path.strip_prefix(&workspace) {
            expected.insert(next_workspace.join(relative), bytes);
        }
    }
    expected
}

fn assert_install_files(
    root: &Path,
    clean: &BTreeMap<PathBuf, (u64, nacre_codec::Hash)>,
    cut: InstallStage,
) {
    let actual = file_hashes(root);
    #[cfg(not(windows))]
    assert_eq!(&actual, clean, "{cut:?}");
    #[cfg(windows)]
    {
        let retried;
        let expected = if matches!(cut, InstallStage::Field(_, WriteStage::Synced)) {
            retried = install_files_after_segment_retry(clean);
            &retried
        } else {
            clean
        };
        assert_eq!(
            actual.keys().collect::<Vec<_>>(),
            expected.keys().collect::<Vec<_>>(),
            "{cut:?}"
        );
        for (path, bytes) in expected {
            // Redo slots record physical file identities and replay history.
            if path
                .parent()
                .and_then(Path::file_name)
                .is_some_and(|parent| parent.as_encoded_bytes().starts_with(b"redo-"))
            {
                continue;
            }
            assert_eq!(actual[path], *bytes, "{cut:?}: {}", path.display());
        }
    }
}

fn replicate_source(root: &Path, source: &PinnedVersion) -> Store {
    let store = Store::open(root).unwrap();
    for (&digest, &length) in source.manifest().fields() {
        if digest != nacre_store::zero_hash(length).unwrap() {
            store
                .put_chunk(
                    digest,
                    length,
                    &source.store().transfer_chunk(digest, length).unwrap(),
                )
                .unwrap();
        }
    }
    store
        .publish(source.release(), source.manifest(), |_| Ok(()))
        .unwrap();
    store
}

#[test]
fn reopen_every_install_durability_boundary() {
    let scratch = Scratch::new();
    let (source, remote, patch) = sparse_fixture(&scratch);
    let verified = patch.verify(source.manifest(), |_, _| Ok(())).unwrap();
    let clean_path = scratch.join("clean-install");
    let clean = replicate_source(&clean_path, &source);
    let mut events = Vec::new();
    clean
        .install_with(
            &verified,
            |digest, length| remote.transfer_chunk(digest, length),
            |event| {
                events.push(event);
                Ok(())
            },
        )
        .unwrap();
    let expected = file_hashes(&clean_path);
    assert!(events.contains(&InstallStage::Current(WriteStage::Renamed)));
    assert!(events.contains(&InstallStage::Manifest(WriteStage::Synced)));
    for (i, event) in events.iter().enumerate() {
        let path = scratch.join(&format!("crash-install-{i}"));
        let store = replicate_source(&path, &source);
        let pinned = store.pin(source.release(), |_| Ok(())).unwrap();
        let mut reached = 0;
        let result = store.install_with(
            &verified,
            |digest, length| remote.transfer_chunk(digest, length),
            |stage| {
                if reached == i {
                    assert_eq!(&stage, event);
                    return Err(nacre_store::Error::Invalid("injected interruption"));
                }
                reached += 1;
                Ok(())
            },
        );
        assert!(result.is_err(), "did not interrupt {event:?}");
        assert_eq!(reached, i);
        drop(store);
        let reopened = Store::open(&path).unwrap();
        assert_eq!(fs::read_dir(path.join(".staging")).unwrap().count(), 0);
        let published = matches!(
            event,
            InstallStage::Current(WriteStage::Renamed | WriteStage::Durable)
        );
        let expected_current = if published {
            patch.target()
        } else {
            patch.source()
        };
        assert_eq!(
            reopened.current().unwrap(),
            Some(*expected_current),
            "{event:?}"
        );
        let actual = reopened.pin(expected_current, |_| Ok(())).unwrap();
        assert_eq!(actual.manifest().model_hash(), expected_current.point.model);
        if !published {
            reopened
                .install(&verified, |digest, length| {
                    remote.transfer_chunk(digest, length)
                })
                .unwrap();
        }
        assert_eq!(reopened.current().unwrap(), Some(*patch.target()));
        assert_eq!(
            reopened.pin(patch.target(), |_| Ok(())).unwrap().manifest(),
            patch.manifest()
        );
        assert_install_files(&path, &expected, *event);
        assert_eq!(pinned.manifest(), source.manifest());
        let digest = pinned
            .manifest()
            .tensor("embed_tokens.weight")
            .unwrap()
            .chunks()[0];
        assert_eq!(
            pinned.store().read_field(digest, CHUNK_ELEMENTS).unwrap(),
            source.store().read_field(digest, CHUNK_ELEMENTS).unwrap()
        );
        // Every source field remains available after either observed head.
        assert_eq!(
            reopened
                .pin(source.release(), |_| Ok(()))
                .unwrap()
                .manifest(),
            source.manifest()
        );
    }
    // A caller can also retry on the same Store instead of reopening it.
    // Cleanup precedes the capacity check so an abandoned staged file cannot
    // consume the very space needed to retry its own installation.
    let retry_path = scratch.join("retry-without-reopen");
    let retry = replicate_source(&retry_path, &source);
    let mut cut = None;
    assert!(
        retry
            .install_with(
                &verified,
                |digest, length| remote.transfer_chunk(digest, length),
                |stage| {
                    if matches!(stage, InstallStage::Field(_, WriteStage::Synced)) {
                        cut = Some(stage);
                        return Err(nacre_store::Error::Invalid(
                            "injected synced field interruption",
                        ));
                    }
                    Ok(())
                }
            )
            .is_err()
    );
    assert_eq!(retry.current().unwrap(), Some(*source.release()));
    assert_eq!(
        fs::read_dir(retry_path.join(".staging")).unwrap().count(),
        usize::from(cfg!(unix))
    );
    retry
        .install(&verified, |digest, length| {
            remote.transfer_chunk(digest, length)
        })
        .unwrap();
    assert_install_files(&retry_path, &expected, cut.unwrap());
    eprintln!(
        "simulated {} install durability interruptions",
        events.len()
    );
}

fn sweep_export(
    scratch: &Scratch,
    label: &str,
    mut run: impl FnMut(&Path, &mut dyn FnMut(ExportStage<'_>) -> Result<()>) -> Result<ExportIndex>,
) {
    let clean = scratch.join(&format!("clean-{label}"));
    let mut events = Vec::new();
    let index = run(&clean, &mut |event| {
        events.push(format!("{event:?}"));
        Ok(())
    })
    .unwrap();
    let expected = file_hashes(&clean);
    for (i, event) in events.iter().enumerate() {
        let path = scratch.join(&format!("crash-{label}-{i}"));
        let mut reached = 0;
        let mut published = false;
        let result = run(&path, &mut |stage| {
            if reached == i {
                assert_eq!(&format!("{stage:?}"), event);
                published = matches!(stage, ExportStage::Renamed | ExportStage::Durable);
                return Err(Error::Invalid("injected export interruption"));
            }
            reached += 1;
            Ok(())
        });
        assert!(result.is_err(), "did not interrupt {event}");
        assert_eq!(reached, i);
        recover_exports(&scratch.0).unwrap();
        assert_eq!(
            fs::read_dir(scratch.join(".nacre-export-staging/folders"))
                .unwrap()
                .count(),
            0
        );
        if published {
            assert_eq!(read_index(&path).unwrap(), index, "{event}");
        } else {
            assert!(!path.exists(), "{event}");
            assert_eq!(run(&path, &mut |_| Ok(())).unwrap(), index);
        }
        compare_exports(&clean, &path, &index);
        assert_eq!(file_hashes(&path), expected, "{event}");
        fs::remove_dir_all(path).unwrap();
    }
    eprintln!(
        "simulated {} {label} export durability interruptions",
        events.len()
    );
}

#[test]
fn reopen_every_export_durability_boundary() {
    let tokenizers = tokenizer_dir().expect("G01 pinned tokenizer test inputs");
    let scratch = Scratch::new();
    let (source, remote, patch) = sparse_fixture(&scratch);
    let verified = patch.verify(source.manifest(), |_, _| Ok(())).unwrap();
    source
        .store()
        .install(&verified, |digest, length| {
            remote.transfer_chunk(digest, length)
        })
        .unwrap();
    let target = source.store().pin(patch.target(), |_| Ok(())).unwrap();
    // Fresh published F32 exercises every fixed-file and shard write stage.
    sweep_export(&scratch, "fresh-f32", |dest, hook| {
        export_with(
            dest,
            &target,
            &tokenizers,
            ExportOptions::new(Codec::F32),
            hook,
        )
    });
    // Incremental runs exercise linked-shard stages and rewritten shards for
    // both codecs, while the old derivatives remain pinned.
    for (codec, label) in [
        (Codec::F32, "incremental-f32"),
        (Codec::Fp8, "incremental-fp8"),
    ] {
        let old = scratch.join(&format!("old-{label}"));
        let previous = export(&old, &source, &tokenizers, options(codec)).unwrap();
        let old_files = file_hashes(&old);
        sweep_export(&scratch, label, |dest, hook| {
            reexport_with(
                dest,
                &old,
                &previous,
                &target,
                &verified,
                ObjectLimit::INITIAL,
                hook,
            )
        });
        assert_eq!(file_hashes(&old), old_files);
        verify_files(&old, &previous).unwrap();
    }
}

#[derive(Clone, Copy, Debug, Default)]
struct Usage {
    logical: u64,
    allocated: u64,
}
impl Usage {
    fn sample(&mut self, root: &Path, baseline: Self) {
        let now = disk_usage(root);
        self.logical = self
            .logical
            .max(now.logical.saturating_sub(baseline.logical));
        self.allocated = self
            .allocated
            .max(now.allocated.saturating_sub(baseline.allocated));
    }
}

fn disk_usage(root: &Path) -> Usage {
    let mut usage = Usage::default();
    let mut inodes = BTreeSet::new();
    let mut pending = vec![root.to_path_buf()];
    while let Some(dir) = pending.pop() {
        for entry in fs::read_dir(dir).unwrap() {
            let entry = entry.unwrap();
            let meta = entry.metadata().unwrap();
            if meta.is_dir() {
                pending.push(entry.path());
                continue;
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                if !inodes.insert((meta.dev(), meta.ino())) {
                    continue;
                }
                usage.allocated += meta.blocks() * 512;
            }
            #[cfg(windows)]
            {
                use nacre_host::windows::capacity::{allocated_bytes, file_identity};
                use std::os::windows::io::AsHandle;

                let file = fs::File::open(entry.path()).unwrap();
                let identity = file_identity(file.as_handle()).unwrap();
                if !inodes.insert((identity.volume_serial, identity.id)) {
                    continue;
                }
                usage.allocated += allocated_bytes(file.as_handle()).unwrap();
            }
            usage.logical += meta.len();
        }
    }
    usage
}

#[test]
#[ignore = "manual tiny-model disk and timing measurement; OS page cache is uncontrolled"]
fn tiny_bridge_timings() {
    let tokenizers = tokenizer_dir().expect("G01 pinned tokenizer inputs");
    let scratch = Scratch::new();
    let mut weights = nonzero(Config::nacre_tiny());
    let repeat = weights.tensor("embed_tokens.weight").unwrap()[..CHUNK_ELEMENTS].to_vec();
    weights.tensor_mut("lm_head.weight").unwrap()[..CHUNK_ELEMENTS].copy_from_slice(&repeat);
    let source = pin(&scratch, &weights);
    let receiver_path = scratch.join("source-store");
    let remote = Store::open(scratch.join("remote")).unwrap();
    // Three modified chunk positions, including repeated identical data in
    // two vocabulary fields, to reproduce realistic incremental work.
    weights.tensor_mut("embed_tokens.weight").unwrap()[0] = 1.0;
    weights.tensor_mut("norm.weight").unwrap()[0] = -0.0;
    weights.tensor_mut("lm_head.weight").unwrap()[0] = 1.0;
    let manifest = remote.ingest(&weights).unwrap();
    let release = next_release(source.release(), &manifest);
    let patch = Patch::build(*source.release(), release, source.manifest(), manifest).unwrap();
    let verified = patch.verify(source.manifest(), |_, _| Ok(())).unwrap();

    let start = Instant::now();
    let receiver = Store::open(&receiver_path).unwrap();
    let pinned = receiver.pin(source.release(), |_| Ok(())).unwrap();
    let pin_time = start.elapsed();
    let scorer = Scorer::from_pinned(&pinned).unwrap();
    let cold_load = start.elapsed();
    let baseline = disk_usage(&receiver_path);
    let mut peak = Usage::default();
    let start = Instant::now();
    receiver
        .install_with(
            &verified,
            |digest, length| remote.transfer_chunk(digest, length),
            |_| {
                peak.sample(&receiver_path, baseline);
                Ok(())
            },
        )
        .unwrap();
    let install_time = start.elapsed();
    let target = receiver.pin(patch.target(), |_| Ok(())).unwrap();
    let start = Instant::now();
    let incremental = scorer.requantize(&receiver, &verified).unwrap();
    let incremental_time = start.elapsed();
    let start = Instant::now();
    let clean = Scorer::from_pinned(&target).unwrap();
    let clean_time = start.elapsed();
    same_snapshot(
        incremental.quantized_weights(),
        clean.quantized_weights(),
        target.manifest(),
    );
    let (codes_bytes, scale_bytes) = target
        .manifest()
        .tensors()
        .iter()
        .map(|tensor| {
            incremental
                .quantized_weights()
                .blocks(tensor.name())
                .unwrap()
                .iter()
                .fold((0usize, 0usize), |(codes, scales), block| {
                    (
                        codes + block.codes().len(),
                        scales + block.scales().len() * 4,
                    )
                })
        })
        .fold((0usize, 0usize), |(codes, scales), (c, s)| {
            (codes + c, scales + s)
        });
    eprintln!(
        "G01 tiny canonical logical fp32={} B, stored source={baseline:?}, target cache codes={codes_bytes} B scales={scale_bytes} B",
        target.manifest().stats().parameters * 4
    );
    eprintln!(
        "G01 tiny pin/open={pin_time:?}, cold application load (open+pin+quantize)={cold_load:?}, install={install_time:?}, peak extra install={peak:?}, incremental requantize={incremental_time:?}, clean requantize={clean_time:?}"
    );

    for (codec, label) in [(Codec::F32, "f32"), (Codec::Fp8, "fp8")] {
        let exports = scratch.join(label);
        fs::create_dir(&exports).unwrap();
        let old = exports.join("old");
        let updated = exports.join("updated");
        let rebuilt = exports.join("rebuilt");
        let previous = export(&old, &source, &tokenizers, options(codec)).unwrap();
        let baseline = disk_usage(&exports);
        let mut peak = Usage::default();
        let start = Instant::now();
        let index = reexport_with(
            &updated,
            &old,
            &previous,
            &target,
            &verified,
            ObjectLimit::INITIAL,
            |_| {
                peak.sample(&exports, baseline);
                Ok(())
            },
        )
        .unwrap();
        let incremental_time = start.elapsed();
        let start = Instant::now();
        let clean_index = export(&rebuilt, &target, &tokenizers, options(codec)).unwrap();
        let clean_time = start.elapsed();
        assert_eq!(index, clean_index);
        compare_exports(&updated, &rebuilt, &index);
        eprintln!(
            "G01 tiny {label}: previous={baseline:?}, peak extra incremental={peak:?}, clean folder={:?}, incremental export={incremental_time:?}, clean export={clean_time:?}",
            disk_usage(&rebuilt)
        );
        if codec == Codec::Fp8 {
            report_fp8_drift(&updated, &weights);
        }
    }
}

#[test]
fn incremental_reuse_checks_staged_digest_against_trusted_source() {
    let tokenizers = tokenizer_dir().expect("G01 pinned tokenizer test inputs");
    let scratch = Scratch::new();
    let (source, remote, patch) = sparse_fixture(&scratch);
    let verified = patch.verify(source.manifest(), |_, _| Ok(())).unwrap();
    source
        .store()
        .install(&verified, |digest, length| {
            remote.transfer_chunk(digest, length)
        })
        .unwrap();
    let target = source.store().pin(patch.target(), |_| Ok(())).unwrap();
    let old = scratch.join("old");
    let previous = export(&old, &source, &tokenizers, options(Codec::Fp8)).unwrap();
    assert!(
        reexport(
            old.join("nested-version"),
            &old,
            &previous,
            &target,
            &verified,
            ObjectLimit::INITIAL
        )
        .is_err()
    );
    verify_files(&old, &previous).unwrap();
    let map = shard::tensor_index_map(&fs::read(old.join(TENSOR_INDEX_FILE)).unwrap());
    let head = old.join(&map["lm_head.weight"]);
    let bytes = fs::read(&head).unwrap();
    let mut tampered = bytes.clone();
    *tampered.last_mut().unwrap() ^= 1;
    let dest = scratch.join("new");
    let result = reexport_with(
        &dest,
        &old,
        &previous,
        &target,
        &verified,
        ObjectLimit::INITIAL,
        |stage| {
            if matches!(stage, ExportStage::Preflight(_)) {
                // Simulate corruption after the initial verification but before
                // the old shard is linked into the staged target.
                fs::write(&head, &tampered)?;
            }
            Ok(())
        },
    );
    assert!(matches!(
        result,
        Err(Error::Invalid("reused file differs from trusted source"))
    ));
    assert!(!dest.exists());
    fs::write(&head, bytes).unwrap();
    recover_exports(&scratch.0).unwrap();
    verify_files(&old, &previous).unwrap();
    let recovered = reexport(
        &dest,
        &old,
        &previous,
        &target,
        &verified,
        ObjectLimit::INITIAL,
    )
    .unwrap();
    let clean = scratch.join("clean");
    assert_eq!(
        recovered,
        export(&clean, &target, &tokenizers, options(Codec::Fp8)).unwrap()
    );
    compare_exports(&dest, &clean, &recovered);
}

/// Numerical drift from the actual dequantized exported bytes through the
/// independent 01 fp32 workbench. This intentionally isolates weight encoding
/// from the external engine's activation and runtime arithmetic.
fn report_fp8_drift(folder: &Path, canonical: &Weights) {
    let mut reconstructed = canonical.tensors().to_vec();
    let mapping = projection::tensor_mapping(canonical.config(), canonical.table()).unwrap();
    let excluded = projection::exclusions(canonical.config());
    let mut max_weight_error = 0.0f32;
    let mut squared = 0.0f64;
    let mut count = 0;
    for (ordinal, physical) in mapping.iter().enumerate() {
        if !projection::quantized(&physical.name, &physical.shape, &excluded) {
            continue;
        }
        let (dtype, shape, codes) = tensor(folder, &physical.name);
        assert_eq!(dtype, Dtype::F8_E4M3);
        assert_eq!(shape, canonical.table()[ordinal].shape);
        let scale_name = format!(
            "{}.weight_scale_inv",
            physical.name.strip_suffix(".weight").unwrap()
        );
        let (dtype, scale_shape, scale_bytes) = tensor(folder, &scale_name);
        assert_eq!(dtype, Dtype::F32);
        assert_eq!(scale_shape, fp8::scale_shape(shape[0], shape[1]));
        let scales = words(&scale_bytes);
        let cols = shape[1];
        for (i, (&code, value)) in codes
            .iter()
            .zip(reconstructed[ordinal].iter_mut())
            .enumerate()
        {
            let row = i / cols;
            let col = i % cols;
            let scale =
                f32::from_bits(scales[row / fp8::BLOCK * scale_shape[1] + col / fp8::BLOCK]);
            let decoded = decode_e4m3(code).unwrap() * scale;
            let error = (decoded - *value).abs();
            max_weight_error = max_weight_error.max(error);
            squared += f64::from(error).powi(2);
            count += 1;
            *value = decoded;
        }
    }
    assert!(count > 0);
    let reconstructed = Weights::from_tensors(canonical.config().clone(), reconstructed).unwrap();
    let tokens = [42, 1534, 0, 9];
    let reference = canonical.forward(&tokens).unwrap();
    let decoded = reconstructed.forward(&tokens).unwrap();
    eprintln!(
        "G01 tiny fp8 dequantized weight drift: {count} words, max_abs={max_weight_error:.8}, rmse={:.8}",
        (squared / count as f64).sqrt()
    );
    for (label, a, b) in [
        ("main", reference.logits, decoded.logits),
        ("mtp", reference.draft_logits, decoded.draft_logits),
    ] {
        let max_error = a
            .iter()
            .flatten()
            .zip(b.iter().flatten())
            .map(|(&a, &b)| (a - b).abs())
            .fold(0.0f32, f32::max);
        let max_reference = a.iter().flatten().map(|v| v.abs()).fold(0.0f32, f32::max);
        // Stable token order on ties.
        let greedy = |row: &[f32]| {
            row.iter()
                .enumerate()
                .fold(0, |best, (i, &v)| if v > row[best] { i } else { best })
        };
        let agreement = a
            .iter()
            .zip(&b)
            .filter(|(a, b)| greedy(a) == greedy(b))
            .count();
        eprintln!(
            "G01 tiny fp8 dequantized {label}: max_abs={max_error:.8}, relative_linf={:.8}, greedy={agreement}/{}",
            max_error / max_reference.max(1.0e-6),
            a.len()
        );
    }
}

#[test]
fn mask_only_update_reuses_all_shards_and_quantized_blocks() {
    let tokenizers = tokenizer_dir().expect("G01 pinned tokenizer test inputs");
    let scratch = Scratch::new();
    let (source, _, _) = sparse_fixture(&scratch);
    let mut config = source.manifest().config().clone();
    let FeedForward::Moe { slots, .. } = &mut config.layers[1].feed_forward else {
        unreachable!()
    };
    slots[0].enabled = false;
    let manifest = Manifest::build(config, |spec, _, j| {
        Ok(source.manifest().tensor(&spec.name).unwrap().chunks()[j])
    })
    .unwrap();
    assert_eq!(manifest.fields(), source.manifest().fields());
    let release = next_release(source.release(), &manifest);
    let patch = Patch::build(*source.release(), release, source.manifest(), manifest).unwrap();
    assert!(patch.missing().is_empty());
    let verified = patch.verify(source.manifest(), |_, _| Ok(())).unwrap();
    source
        .store()
        .install(&verified, |_, _| panic!("no transfers"))
        .unwrap();
    let target = source.store().pin(&release, |_| Ok(())).unwrap();
    let old = Scorer::from_pinned(&source).unwrap();
    let updated = old.requantize(source.store(), &verified).unwrap();
    let clean = Scorer::from_pinned(&target).unwrap();
    same_snapshot(
        updated.quantized_weights(),
        clean.quantized_weights(),
        target.manifest(),
    );
    for tensor in target.manifest().tensors() {
        let before = old.quantized_weights().blocks(tensor.name()).unwrap();
        let after = updated.quantized_weights().blocks(tensor.name()).unwrap();
        for (a, b) in before.iter().zip(after) {
            assert!(std::ptr::eq(a.codes(), b.codes()));
            assert!(std::ptr::eq(a.scales(), b.scales()));
        }
    }
    for (options, label) in [
        (ExportOptions::new(Codec::F32), "f32"),
        (options(Codec::Fp8), "fp8"),
    ] {
        let old = scratch.join(&format!("mask-old-{label}"));
        let new = scratch.join(&format!("mask-new-{label}"));
        let clean = scratch.join(&format!("mask-clean-{label}"));
        let previous = export(&old, &source, &tokenizers, options).unwrap();
        let old_shards = previous
            .files
            .as_slice()
            .iter()
            .filter(|file| file.path.as_str().ends_with(".safetensors"))
            .cloned()
            .collect::<Vec<_>>();
        let mut linked = 0;
        let index = reexport_with(
            &new,
            &old,
            &previous,
            &target,
            &verified,
            ObjectLimit::INITIAL,
            |event| {
                if let ExportStage::File(name, state) = event
                    && name.ends_with(".safetensors")
                {
                    assert_eq!(state, FileStage::Linked, "mask-only patch rewrote {name}");
                    linked += 1;
                }
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(linked, old_shards.len());
        for shard in old_shards {
            assert_eq!(folder::record(&index, shard.path.as_str()).unwrap(), &shard);
        }
        assert!(previous.mapping.as_slice()[1].rows.as_slice()[0].enabled);
        assert!(!index.mapping.as_slice()[1].rows.as_slice()[0].enabled);
        assert_ne!(previous.id(), index.id());
        assert_eq!(
            index,
            export(&clean, &target, &tokenizers, options).unwrap()
        );
        compare_exports(&new, &clean, &index);
        verify_files(&old, &previous).unwrap();
    }
}

#[test]
fn format_two_heterogeneous_growth_incremental_export_and_verified_restore() {
    use nacre_model::{GrowthAxis, Profile};
    use nacre_store::{StructuralChange, StructuralPlan, zero_hash};
    use std::sync::Arc;
    let Some(tokenizers) = tokenizer_dir() else {
        return;
    };
    let scratch = Scratch::new();
    let source_store = Store::open(scratch.join("source")).unwrap();
    // Eight enabled slots suffice for a legal full model. Keep a ninth
    // disabled slot at a paged ID in one layer to exercise inverse mapping.
    let mut config = Config::nacre();
    for layer in config.layers.iter_mut().chain([&mut config.mtp]) {
        if let FeedForward::Moe { slots, .. } = &mut layer.feed_forward {
            slots.truncate(8);
        }
    }
    let FeedForward::Moe { slots, .. } = &mut config.mtp.feed_forward else {
        unreachable!()
    };
    slots.push(ExpertSlot {
        id: 577,
        enabled: false,
    });
    let parent = Manifest::build(config, |spec, geometry, j| {
        let n = geometry.chunk_elements(j)?;
        let entries: &[(usize, u32)] = match (spec.name.as_str(), j) {
            ("embed_tokens.weight", 0) => &[(0, 0x3f80_0000), (65535, 0x8000_0000)],
            ("embed_tokens.weight", 606) => &[(0, 1)],
            ("lm_head.weight", 0) => &[(0, 0x3f80_0000)],
            ("norm.weight", 0) => &[(0, 0x3f80_0000)],
            ("mtp.enorm.weight" | "mtp.hnorm.weight" | "mtp.shared_head.norm.weight", 0) => {
                &[(0, 0x3f80_0000)]
            }
            ("mtp.eh_proj.weight", 0) => &[(512, 0x3f80_0000)],
            ("mtp.mlp.experts.577.down_proj.weight", 0) => &[(63, 0x8000_0000)],
            _ => return zero_hash(n),
        };
        let mut bytes = vec![0; n * 4];
        for &(i, bits) in entries {
            bytes[i * 4..i * 4 + 4].copy_from_slice(&bits.to_le_bytes());
        }
        source_store.put_field(&bytes)
    })
    .unwrap();
    assert_eq!(parent.config().profile, Profile::Nacre);
    let from = Release::new(
        3,
        0,
        [0x11; 32],
        Point {
            height: 7,
            model: parent.model_hash(),
        },
    )
    .unwrap();
    source_store.publish(&from, &parent, |_| Ok(())).unwrap();
    let pin = source_store.pin(&from, |_| Ok(())).unwrap();
    let changes = [
        StructuralChange::Grow(GrowthAxis::Residual, None, 768),
        StructuralChange::Grow(GrowthAxis::BlockWidth, Some(Block::Main(0)), 768),
        StructuralChange::Grow(GrowthAxis::KdaChannels, Some(Block::Main(0)), 128),
        StructuralChange::Grow(GrowthAxis::KeyChannels, Some(Block::Main(3)), 192),
        StructuralChange::Grow(GrowthAxis::BlockWidth, Some(Block::Mtp), 768),
        StructuralChange::Widen(Block::Mtp, 544),
        StructuralChange::Allocate(Block::Main(3), 255),
        StructuralChange::AddLayer,
        StructuralChange::AddLayer,
        StructuralChange::Allocate(Block::Main(17), u32::MAX),
        StructuralChange::Enable(Block::Main(17), u32::MAX),
    ];
    let plan = StructuralPlan::preflight_batch(&parent, &changes, u128::MAX).unwrap();
    let target = plan
        .materialize(
            &parent,
            |ordinal, j| {
                let t = &parent.tensors()[ordinal];
                Ok(Arc::from(source_store.read_field(
                    t.chunks()[j],
                    t.geometry().chunk_elements(j)?,
                )?))
            },
            |bytes| source_store.put_field(&bytes),
        )
        .unwrap();
    let to = next_release(&from, &target);
    source_store.publish(&to, &target, |_| Ok(())).unwrap();
    let next = source_store.pin(&to, |_| Ok(())).unwrap();
    let patch = Patch::build(from, to, &parent, target.clone()).unwrap();
    let checked = patch
        .verify(&parent, |a, b| {
            authenticate(&from, a)?;
            authenticate(&to, b)
        })
        .unwrap();

    let options = ExportOptions::new(Codec::F32);
    let old_folder = scratch.join("old");
    let new_folder = scratch.join("incremental");
    let clean_folder = scratch.join("clean");
    let old_index = export(&old_folder, &pin, &tokenizers, options).unwrap();
    let new_index = reexport(
        &new_folder,
        &old_folder,
        &old_index,
        &next,
        &checked,
        options.object_limit,
    )
    .unwrap();
    let clean = export(&clean_folder, &next, &tokenizers, options).unwrap();
    assert_eq!(new_index, clean);
    assert_eq!(new_index.codec_version.as_str(), "2");
    assert!(new_index.is_published());
    assert_eq!(
        ExportIndex::decode_exact(&new_index.encode_to_vec()).unwrap(),
        new_index
    );
    assert_eq!(
        new_index.mapping.as_slice()[18].rows.as_slice()[8],
        Row {
            slot: 577,
            enabled: false
        }
    );
    assert!(new_index.mapping.as_slice()[16].bypass);

    assert!(new_index.mapping.as_slice()[17].bypass);
    assert_eq!(
        new_index.mapping.as_slice()[17].rows.as_slice().last(),
        Some(&Row {
            slot: u32::MAX,
            enabled: true,
        })
    );

    let restored = Store::open(scratch.join("restored")).unwrap();
    let workbench = load_f32_workbench(&new_folder, &restored, &to, options.object_limit, |r| {
        authenticate(&to, r)
    })
    .unwrap();
    assert_eq!(workbench.config(), target.config());
    assert_eq!(
        workbench.tensor("embed_tokens.weight").unwrap()[255 * 768 + 255].to_bits(),
        0x8000_0000
    );
    assert_eq!(
        workbench.tensor("embed_tokens.weight").unwrap()[256 * 768 + 256].to_bits(),
        1
    );
    assert_eq!(workbench.tensor("mtp.eh_proj.weight").unwrap()[768], 1.0);
    assert_eq!(
        workbench
            .tensor("mtp.mlp.experts.577.down_proj.weight")
            .unwrap()[63]
            .to_bits(),
        0x8000_0000
    );
    assert_eq!(restored.current().unwrap(), None);
    let before = Scorer::from_store(&source_store, &parent).unwrap();
    let after = Scorer::from_store(&restored, &target).unwrap();
    let before = before.session().unwrap().push(0).unwrap();
    let after = after.session().unwrap().push(0).unwrap();
    assert_eq!(after, before);
    let undo = Patch::build(to, from, &target, parent.clone()).unwrap();
    let undo = undo
        .verify(&target, |a, b| {
            authenticate(&to, a)?;
            authenticate(&from, b)
        })
        .unwrap();
    source_store
        .install(&undo, |_, _| {
            panic!("the pinned source retains all reverse fields")
        })
        .unwrap();
    assert_eq!(source_store.current().unwrap(), Some(from));
    assert_eq!(next.manifest(), &target);
    verify_files(&new_folder, &new_index).unwrap();
    assert_eq!(after[0], 1_478_983);
}

#[test]
#[cfg(windows)]
fn win_export_copy_across_volumes() -> Result<()> {
    use nacre_host::windows::capacity::file_identity;
    use std::os::windows::io::AsHandle;

    let first = Scratch::new();
    let second = Scratch::new_in(Path::new(
        &std::env::var_os("NACRE_EXPORT_TEST_OTHER_VOLUME").expect("second NTFS volume test root"),
    ));
    let source = first.join("source");
    fs::create_dir(&source)?;
    let bytes = b"immutable export payload";
    fs::write(source.join("payload"), bytes)?;
    let records = folder::collect_files(&source)?;
    let record = &records[0];

    for (root, expected_link) in [(&first, true), (&second, false)] {
        let destination = root.join("published");
        let mut linked = false;
        let mut synced = false;
        super::common_transaction(
            &destination,
            &mut |event| {
                linked |= event == ExportStage::File("payload", FileStage::Linked);
                synced |= event == ExportStage::File("payload", FileStage::Synced);
                Ok(())
            },
            |stage, progress| folder::reuse_file(&source, record, stage, "payload", progress),
        )?;
        let original = fs::File::open(source.join("payload"))?;
        let copy = fs::File::open(destination.join("payload"))?;
        let original_id = file_identity(original.as_handle())?;
        let copy_id = file_identity(copy.as_handle())?;
        assert_eq!(
            copy_id.volume_serial == original_id.volume_serial,
            expected_link
        );
        assert_eq!(copy_id == original_id, expected_link);
        assert_eq!(linked, expected_link);
        assert_eq!(synced, !expected_link);
        assert_eq!(fs::read(destination.join("payload"))?, bytes);
        folder::verified_file(&destination, record)?;
        println!("expected link={expected_link}, observed linked={linked}, synced={synced}");
    }

    fs::write(source.join("payload"), b"modified export payload!")?;
    let destination = second.join("rejected");
    assert!(matches!(
        super::common_transaction(&destination, &mut |_| Ok(()), |stage, progress| {
            folder::reuse_file(&source, record, stage, "payload", progress)
        }),
        Err(Error::Invalid("reused file differs from trusted source"))
    ));
    assert!(!destination.exists());
    recover_exports(&second.0)?;
    assert_eq!(fs::read(second.join("published").join("payload"))?, bytes);
    Ok(())
}

#[test]
fn export_publication_cold_restart() -> Result<()> {
    use std::process::Command;

    const PHASE: &str = "NACRE_BRIDGE_RESTART_PHASE";
    const ROOT: &str = "NACRE_BRIDGE_RESTART_ROOT";
    const STOPPED: i32 = 76;
    const FILES: [(&str, &[u8]); 2] = [
        ("config.json", b"fixture configuration"),
        ("model.safetensors", b"fixture tensor data"),
    ];

    let check = |root: &Path, published| -> Result<()> {
        let destination = root.join("published");
        assert_eq!(destination.is_dir(), published);
        if published {
            assert_eq!(fs::read_dir(&destination)?.count(), FILES.len());
            for (file, bytes) in FILES {
                assert_eq!(fs::read(destination.join(file))?, bytes, "{file}");
            }
        }
        recover_exports(root)?;
        assert_eq!(
            fs::read_dir(root.join(".nacre-export-staging/folders"))?.count(),
            0
        );
        assert_eq!(destination.is_dir(), published);
        Ok(())
    };

    if let Some(phase) = std::env::var_os(PHASE) {
        let root = PathBuf::from(std::env::var_os(ROOT).expect("restart fixture root"));
        let boundary = match phase.to_str() {
            Some("stage") => ExportStage::DirectorySynced,
            Some("renamed") => ExportStage::Renamed,
            Some("durable" | "power-cut") => ExportStage::Durable,
            Some("verify") => return check(&root, true),
            _ => panic!("unknown restart fixture phase {phase:?}"),
        };
        super::common_transaction(
            &root.join("published"),
            &mut |event| {
                if event == boundary {
                    println!("BRIDGE reached {event:?}");
                    std::io::stdout().flush()?;
                    if phase == "power-cut" {
                        loop {
                            std::thread::park();
                        }
                    }
                    std::process::exit(STOPPED);
                }
                Ok(())
            },
            |stage, progress| {
                for (file, bytes) in FILES {
                    folder::write_new(stage, file, bytes, progress)?;
                }
                Ok(())
            },
        )?;
        panic!("restart fixture skipped {boundary:?}");
    }

    let scratch = Scratch::new();
    for (phase, published) in [("stage", false), ("renamed", true), ("durable", true)] {
        let root = scratch.join(phase);
        fs::create_dir(&root)?;
        let child = Command::new(std::env::current_exe()?)
            .args([
                "--exact",
                "tests::bridge::export_publication_cold_restart",
                "--nocapture",
            ])
            .env(ROOT, &root)
            .env(PHASE, phase)
            .output()?;
        assert_eq!(
            child.status.code(),
            Some(STOPPED),
            "{phase}: {}\n{}",
            String::from_utf8_lossy(&child.stdout),
            String::from_utf8_lossy(&child.stderr)
        );
        check(&root, published)?;
    }
    Ok(())
}

#[test]
fn f32_roundtrip_compacted_router_rows() {
    let tokenizers = tokenizer_dir().expect("pinned tokenizer inputs");
    let scratch = Scratch::new();
    let mut config = Config::nacre_tiny();
    let FeedForward::Moe { slots, .. } = &mut config.mtp.feed_forward else {
        unreachable!()
    };
    slots.truncate(8);
    slots.extend([
        ExpertSlot {
            id: 20,
            enabled: true,
        },
        ExpertSlot {
            id: 21,
            enabled: false,
        },
    ]);
    let width = config.mtp.h;
    let layer = config.n as u32;
    let gate = "mtp.mlp.gate.weight";
    let bias = "mtp.mlp.gate.e_score_correction_bias";
    let gate_key = config.checkpoint_name(gate).unwrap();
    let bias_key = config.checkpoint_name(bias).unwrap();
    let mut weights = Weights::zero(config).unwrap();
    for (row, value) in [(7, 10.0), (8, -12.0), (9, 14.0)] {
        weights.tensor_mut(gate).unwrap()[row * width] = value;
        weights.tensor_mut(bias).unwrap()[row] = value;
    }
    let source = pin(&scratch, &weights);
    let slice = Slice::Experts { count: 8 };
    let routes = RoutingCounts::from([((layer, 20), 1)]);
    let expected = preview(source.manifest(), &slice, &routes).unwrap();
    let folder = scratch.join("slice");
    let index = export_slice_with(
        &folder,
        &source,
        tokenizers,
        slice,
        &routes,
        ObjectLimit::INITIAL,
        |_| Ok(()),
    )
    .unwrap();
    assert_eq!(read_index(&folder).unwrap(), index);
    assert_eq!(index.mapping.as_slice(), expected.mapping);
    assert_eq!(
        index
            .files
            .as_slice()
            .iter()
            .map(|file| u128::from(file.length))
            .sum::<u128>(),
        expected.file_bytes
    );
    let rows = index.mapping.as_slice().last().unwrap().rows.as_slice();
    assert_eq!(
        rows.last(),
        Some(&Row {
            slot: 20,
            enabled: true
        })
    );
    assert!(rows.iter().all(|row| row.enabled));
    let map = shard::tensor_index_map(&fs::read(folder.join(TENSOR_INDEX_FILE)).unwrap());
    for (key, position, shape) in [
        (gate_key, 7 * width, vec![8, width]),
        (bias_key, 7, vec![8]),
    ] {
        let bytes = fs::read(folder.join(&map[&key])).unwrap();
        let tensor = safetensors::SafeTensors::deserialize(&bytes)
            .unwrap()
            .tensor(&key)
            .unwrap();
        assert_eq!(tensor.shape(), shape);
        assert_eq!(
            tensor.data()[position * 4..(position + 1) * 4],
            (-12.0f32).to_le_bytes()
        );
    }
    let restored = Store::open(scratch.join("restored")).unwrap();
    assert!(
        import_f32(
            folder,
            &restored,
            source.release(),
            ObjectLimit::INITIAL,
            |_| Ok(())
        )
        .is_err()
    );
}
