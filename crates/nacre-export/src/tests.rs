use std::{
    collections::BTreeSet,
    fs,
    io::{BufWriter, Write},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

use nacre_codec::{Decode, Encode, HashContext, h};
use nacre_model::{Config, ExpertSlot, FeedForward, Weights};
use nacre_store::{Manifest, Store};
use safetensors::{Dtype, SafeTensors};

use super::*;

#[path = "tests/files_3_5_5_python.rs"]
mod files_3_5_5_python;

const REFERENCE_CONFIG_LENGTH: u64 = 69_416;

pub(crate) struct Scratch(pub(crate) PathBuf);
impl Scratch {
    pub(crate) fn new() -> Self {
        Self::new_in(&std::env::temp_dir())
    }

    fn new_in(base: &Path) -> Self {
        // Set the default owner before creating Windows test objects.
        #[cfg(windows)]
        nacre_host::windows::security::own_new_objects().expect("set Windows test object owner");

        static ID: AtomicU64 = AtomicU64::new(0);
        loop {
            let path = base.join(format!(
                "nacre-b9-{}-{}",
                std::process::id(),
                ID.fetch_add(1, Ordering::Relaxed)
            ));
            match fs::create_dir(&path) {
                Ok(()) => return Self(path),
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(err) => panic!("create test folder: {err}"),
            }
        }
    }
    pub(crate) fn join(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()
}
fn tokenizer_dir() -> Option<PathBuf> {
    let path = std::env::var_os("NACRE_TEXT_TOKENIZER_DIR")
        .map_or_else(|| root().join(".local/inputs/tokenizer"), PathBuf::from);
    if !path.is_dir() {
        eprintln!("skipping test because the tokenizer artifact directory is missing");
        return None;
    }
    Some(path)
}

fn release(manifest: &Manifest) -> Release {
    Release {
        network: nacre_codec::Network::from_id(17).unwrap(),
        fork: 2,
        block_id: [0x9a; 32],
        point: Point {
            height: 23,
            model: manifest.model_hash(),
        },
    }
}
fn pin(scratch: &Scratch, weights: &Weights) -> PinnedVersion {
    let store = Store::open(scratch.join("source-store")).unwrap();
    let manifest = store.ingest(weights).unwrap();
    let release = release(&manifest);
    store.publish(&release, &manifest, |_| Ok(())).unwrap();
    store.pin(&release, |_| Ok(())).unwrap()
}

#[cfg(unix)]
thread_local! {
    pub(super) static DISK_ERRNO: std::cell::Cell<Option<i32>> = const { std::cell::Cell::new(None) };
}

/// Capacity source for staging admission. `DISK_ERRNO` injects a measurement
/// failure on the locked staging filesystem and passes the error to admission.
#[cfg(unix)]
pub(super) struct StagingProbe<'a>(pub &'a dyn node_capacity::Source);

#[cfg(unix)]
impl node_capacity::Source for StagingProbe<'_> {
    fn disk(&self, path: &Path) -> Option<u128> {
        self.0.disk(path)
    }

    fn memory(&self) -> Option<u128> {
        self.0.memory()
    }

    fn held_work_memory(&self) -> Option<u128> {
        self.0.held_work_memory()
    }

    fn try_disk(&self, path: &Path) -> std::io::Result<Option<u128>> {
        if let Some(errno) = DISK_ERRNO.get() {
            return Err(std::io::Error::from_raw_os_error(errno));
        }
        self.0.try_disk(path)
    }

    fn try_memory(&self) -> std::io::Result<Option<u128>> {
        self.0.try_memory()
    }

    fn filesystem(&self, path: &Path) -> Option<node_capacity::FilesystemCapacity> {
        self.0.filesystem(path)
    }

    fn try_filesystem(
        &self,
        path: &Path,
    ) -> std::io::Result<Option<node_capacity::FilesystemCapacity>> {
        if let Some(errno) = DISK_ERRNO.get() {
            return Err(std::io::Error::from_raw_os_error(errno));
        }
        self.0.try_filesystem(path)
    }
}

#[cfg(unix)]
#[test]
fn export_stops_on_a_failed_disk_measurement() {
    let Some(tokenizer) = tokenizer_dir() else {
        return;
    };
    let scratch = Scratch::new();
    let version = pin(&scratch, &Weights::zero(Config::nacre_tiny()).unwrap());
    let dest = scratch.join("export");
    let staging = scratch.join(".nacre-export-staging/folders");
    for errno in [5, 13] {
        let abandoned = staging.join("abandoned");
        // Create the abandoned payload through the transaction to keep its
        // private directory layout identical to a failed export.
        let interrupted = common_transaction(
            &scratch.join("abandoned"),
            &mut |_| Ok(()),
            |dir, progress| {
                folder::write_new(dir, "payload", b"interrupted", progress)?;
                Err::<(), _>(Error::Invalid("injected interruption"))
            },
        );
        assert!(matches!(
            interrupted,
            Err(Error::Invalid("injected interruption"))
        ));
        assert!(abandoned.join("payload").is_file());

        // Capacity admission holds the staging lock. It runs after reclaiming
        // abandoned stages and before creating the stage directory or emitting
        // progress events.
        DISK_ERRNO.set(Some(errno));
        let result = export_with(&dest, &version, &tokenizer, options(Codec::F32), |event| {
            panic!("progress before the staged volume was admitted: {event:?}");
        });
        DISK_ERRNO.set(None);
        let Error::Node(nacre_order::node::Failure::Io(error)) = result.unwrap_err() else {
            panic!("expected disk measurement error");
        };
        assert_eq!(error.raw_os_error(), Some(errno));
        assert!(!abandoned.try_exists().unwrap());
        assert!(!dest.try_exists().unwrap());
        assert!(!staging.join("export").try_exists().unwrap());
        println!(
            "staging measurement errno={errno}; abandoned stage reclaimed, no payload or destination"
        );
    }
    export(&dest, &version, &tokenizer, options(Codec::F32)).unwrap();
    readback(&dest, version.release()).unwrap();
}

struct TestImported {
    weights: Weights,
    manifest: Vec<u8>,
    index: ExportIndex,
}

fn readback(folder: impl AsRef<Path>, expected: &Release) -> Result<TestImported> {
    let scratch = Scratch::new();
    let store = Store::open(scratch.join("imported"))?;
    let index = import_f32(folder, &store, expected, ObjectLimit::INITIAL, |_| Ok(()))?;
    assert_eq!(store.current()?, Some(*expected));
    let pin = store.pin(expected, |_| Ok(()))?;
    Ok(TestImported {
        weights: store.materialize(pin.manifest())?,
        manifest: pin.manifest().encode()?,
        index,
    })
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
fn same_bits(a: &Weights, b: &Weights) {
    assert_eq!(a.config(), b.config());
    assert_eq!(a.table(), b.table());
    for (spec, (a, b)) in a.table().iter().zip(a.tensors().iter().zip(b.tensors())) {
        assert_eq!(a.len(), b.len());
        assert!(
            a.iter().zip(b).all(|(&a, &b)| a.to_bits() == b.to_bits()),
            "bit mismatch in {}",
            spec.name
        );
    }
}

fn nonzero(config: Config) -> Weights {
    // Integer xorshift, then exactly representable small binary fractions. Norm
    // gains remain near one to exercise the actual workbench rather than zero
    // outputs, and experts receive distinct finite router scores.
    let mut state = 0xc13f_4c89u32;
    let table = config.tensor_table().unwrap();
    let tensors = table
        .iter()
        .map(|spec| {
            let (base, divisor) = if spec.name.ends_with("norm.weight") {
                (1.0, 2048.0)
            } else if spec.name.ends_with("_scale") {
                (0.5, 2048.0)
            } else {
                (0.0, 512.0)
            };
            (0..spec.count as usize)
                .map(|_| {
                    state ^= state << 13;
                    state ^= state >> 17;
                    state ^= state << 5;
                    base + ((state % 257) as i32 - 128) as f32 / divisor
                })
                .collect()
        })
        .collect();
    Weights::from_tensors(config, tensors).unwrap()
}

fn options(codec: Codec) -> ExportOptions {
    ExportOptions {
        codec,
        shard_payload_bytes: 4 * 1024 * 1024,
        object_limit: ObjectLimit::INITIAL,
    }
}

#[test]
fn index_wire_grammar_and_path_checks() {
    use nacre_codec::VarU64;
    let release = Release {
        network: nacre_codec::Network::Devnet,
        fork: 5,
        block_id: [7; 32],
        point: Point {
            height: 11,
            model: [13; 32],
        },
    };
    let index = ExportIndex {
        format: 1,
        release,
        codec: Codec::F32,
        codec_version: BoundedString::new("1".into()).unwrap(),
        settings: BoundedBytes::new(vec![]).unwrap(),
        slice: Slice::Full,
        mapping: List::new(vec![
            LayerMap {
                layer: 0,
                bypass: true,
                rows: List::new(vec![]).unwrap(),
            },
            LayerMap {
                layer: 1,
                bypass: false,
                rows: List::new(
                    (250..258)
                        .map(|slot| Row {
                            slot,
                            enabled: true,
                        })
                        .chain([Row {
                            slot: 900,
                            enabled: false,
                        }])
                        .collect(),
                )
                .unwrap(),
            },
        ])
        .unwrap(),
        files: List::new(vec![File {
            path: BoundedString::new("a/b".into()).unwrap(),
            length: 42,
            digest: [0xa1; 32],
        }])
        .unwrap(),
    };
    let mut expected = Vec::new();
    expected.extend_from_slice(&1u16.to_le_bytes());
    expected.extend_from_slice(&1u16.to_le_bytes());
    expected.extend_from_slice(&3u32.to_le_bytes());
    expected.extend_from_slice(&5u32.to_le_bytes());
    expected.extend_from_slice(&[7; 32]);
    expected.extend_from_slice(&11u64.to_le_bytes());
    expected.extend_from_slice(&[13; 32]);
    assert_eq!(expected.len(), 84);
    expected.extend_from_slice(&[0, 1, b'1', 0, 0, 2]);
    expected.extend_from_slice(&[0, 0, 0, 0, 1, 0, 1, 0, 0, 0, 0, 9]);
    for slot in 250..258u32 {
        expected.extend_from_slice(&slot.to_le_bytes());
        expected.push(1);
    }
    expected.extend_from_slice(&900u32.to_le_bytes());
    expected.push(0);
    expected.extend_from_slice(&[1, 3, b'a', b'/', b'b']);
    expected.extend_from_slice(&42u64.to_le_bytes());
    expected.extend_from_slice(&[0xa1; 32]);
    assert_eq!(index.encode_to_vec(), expected);
    assert_eq!(index.encoded_len(), expected.len() as u128);
    assert_eq!(ExportIndex::decode_exact(&expected).unwrap(), index);
    assert_eq!(index.id(), h(HashContext::ExportIndex, &expected));
    assert_eq!(
        index.release.id(),
        h(HashContext::Release, &expected[2..84])
    );
    let mut bad_release = expected.clone();
    bad_release[4..8].fill(0);
    assert!(ExportIndex::decode_exact(&bad_release).is_err());
    let local = ExportIndex {
        codec: Codec::Fp8,
        codec_version: BoundedString::new(crate::LOCAL_CODEC_VERSION.into()).unwrap(),
        settings: BoundedBytes::new(vec![1]).unwrap(),
        ..index.clone()
    };
    let mut local_wire = local.encode_to_vec();
    assert_eq!(
        ExportIndex::decode_local(&local_wire, ObjectLimit::INITIAL).unwrap(),
        local
    );
    local_wire[4..8].fill(0);
    assert!(ExportIndex::decode_local(&local_wire, ObjectLimit::INITIAL).is_err());
    for network in [1, 4, u32::MAX] {
        let mut valid = index.clone();
        valid.release = Release::new(network, 0, release.block_id, release.point).unwrap();
        assert_eq!(
            ExportIndex::decode_exact(&valid.encode_to_vec()).unwrap(),
            valid
        );
    }
    let mut bad = expected.clone();
    bad.push(0);
    assert!(ExportIndex::decode_exact(&bad).is_err());
    let mut bad = expected.clone();
    for reserved in [1, 2, 3] {
        bad[84] = reserved;
        assert!(ExportIndex::decode_exact(&bad).is_err());
    }
    let mut bad = expected.clone();
    bad.splice(85..86, [0x81, 0]);
    assert!(ExportIndex::decode_exact(&bad).is_err());
    for path in [
        "",
        "/a",
        "../a",
        "a/../b",
        "a//b",
        "a/",
        "a/./b",
        "a\\b",
        "C:/a",
        INDEX_FILE,
        LOCAL_INDEX_FILE,
    ] {
        let mut bad = index.clone();
        let mut files = bad.files.into_inner();
        files[0].path = BoundedString::new(path.into()).unwrap();
        bad.files = List::new(files).unwrap();
        assert!(bad.validate().is_err(), "accepted {path:?}");
    }
    let mut bad = index.clone();
    let mut layers = bad.mapping.into_inner();
    let mut rows = layers[1].rows.clone().into_inner();
    rows[0].enabled = false;
    layers[1].rows = List::new(rows).unwrap();
    bad.mapping = List::new(layers).unwrap();
    assert!(bad.validate().is_err());
    assert_eq!(VarU64(65536).encode_to_vec(), [0x80, 0x80, 0x04]);
}

fn test_index_without_files() -> ExportIndex {
    let row = |slot| Row {
        slot,
        enabled: true,
    };
    ExportIndex {
        format: 1,
        release: Release {
            network: nacre_codec::Network::Devnet,
            fork: 5,
            block_id: [7; 32],
            point: Point {
                height: 11,
                model: [13; 32],
            },
        },
        codec: Codec::F32,
        codec_version: BoundedString::new(CODEC_VERSION.into()).unwrap(),
        settings: BoundedBytes::new(vec![]).unwrap(),
        slice: Slice::Full,
        mapping: List::new(vec![
            LayerMap {
                layer: 0,
                bypass: true,
                rows: List::new(vec![]).unwrap(),
            },
            LayerMap {
                layer: 1,
                bypass: false,
                rows: List::new((250..258).map(row).collect()).unwrap(),
            },
        ])
        .unwrap(),
        files: List::new(vec![]).unwrap(),
    }
}

/// A valid published index whose exact wire length is `target` bytes.
/// Paths of 128..=512 bytes keep a two-byte length prefix, so adding one
/// path byte adds exactly one wire byte.
fn index_with_len(target: u128) -> ExportIndex {
    const BASE: usize = 300;
    const MAX_PATH: usize = 512;
    let path = |i: usize, len: usize| {
        let head = format!("d{i:06}/");
        BoundedString::new(format!("{head}{}", "x".repeat(len - head.len()))).unwrap()
    };
    let mut index = test_index_without_files();
    // With n files (128 <= n < 16384) the count prefix is two bytes.
    let fixed = index.encoded_len() - 1 + 2;
    let entry = (2 + BASE + 8 + 32) as u128;
    let count = ((target - fixed) / entry) as usize;
    assert!((128..16384).contains(&count));
    let mut extra = (target - fixed - entry * count as u128) as usize;
    let files = (0..count)
        .rev()
        .map(|i| {
            let add = extra.min(MAX_PATH - BASE);
            extra -= add;
            File {
                path: path(i, BASE + add),
                length: 1,
                digest: [1; 32],
            }
        })
        .collect::<Vec<_>>();
    assert_eq!(extra, 0);
    index.files = List::new(files.into_iter().rev().collect()).unwrap();
    assert_eq!(index.encoded_len(), target);
    index
}

#[test]
fn active_object_limit_bounds_the_export_index() {
    use nacre_codec::Reader;
    // Explicit local budget, within the full u64 wire domain.
    assert!(ObjectLimit::new(0).is_err());
    assert_eq!(ObjectLimit::new(1_048_576).unwrap().bytes(), 1 << 20);
    assert_eq!(ObjectLimit::new(1_073_741_824).unwrap().bytes(), 1 << 30);
    assert!(ObjectLimit::new(u64::MAX).is_ok());
    assert_eq!(ObjectLimit::default(), ObjectLimit::INITIAL);
    assert_eq!(ObjectLimit::INITIAL.bytes(), u64::MAX);

    let limit = ObjectLimit::new(1 << 20).unwrap();
    let scratch = Scratch::new();
    for (target, fits) in [
        ((1 << 20) - 1, true),
        (1 << 20, true),
        ((1 << 20) + 1, false),
    ] {
        let index = index_with_len(target);
        let wire = index.encode_to_vec();
        assert_eq!(wire.len() as u128, target);
        // Encoding side: the checked index (also run before writing).
        assert_eq!(index.validate_with(limit).is_ok(), fits, "{target}");
        assert!(index.validate_with(ObjectLimit::INITIAL).is_ok());
        // Standalone decoding.
        assert_eq!(
            ExportIndex::decode_exact_with(&wire, limit).is_ok(),
            fits,
            "{target}"
        );
        assert_eq!(
            ExportIndex::decode_exact_with(&wire, ObjectLimit::INITIAL).unwrap(),
            index
        );
        // Embedded decoding: an adjacent record after the index does not
        // count against the index's own limit.
        let mut stream = wire.clone();
        stream.extend_from_slice(&[0xee; 64]);
        let mut reader = Reader::new(&stream);
        let embedded = ExportIndex::decode_embedded(&mut reader, limit);
        assert_eq!(embedded.is_ok(), fits, "{target}");
        if fits {
            assert_eq!(embedded.unwrap(), index);
            assert_eq!(reader.remaining(), 64);
        }
        if !fits {
            // A folder read rejects the length before resolving a manifest.
            let folder = scratch.join(&format!("index-{target}"));
            fs::create_dir(&folder).unwrap();
            fs::write(folder.join(INDEX_FILE), &wire).unwrap();
            assert!(matches!(
                read_index_with(&folder, limit),
                Err(Error::Nbe(nacre_codec::Error::InvalidValue(
                    "export index ObjectLimit"
                )))
            ));
        }
    }
    // The length is refused before any field is decoded.
    let junk = vec![0xff; (1 << 20) + 1];
    assert_eq!(
        ExportIndex::decode_exact_with(&junk, limit),
        Err(nacre_codec::Error::InvalidValue("export index ObjectLimit"))
    );
    assert!(matches!(
        ExportIndex::decode_exact_with(&junk[..1 << 20], limit),
        Err(err) if err != nacre_codec::Error::InvalidValue("export index ObjectLimit")
    ));
    // High setting, length only: above the initial limit but within 1 GiB.
    let high = ObjectLimit::new(1 << 30).unwrap();
    assert!(high.check_len((1 << 28) + 1).is_ok());
    assert!(ObjectLimit::INITIAL.check_len((1 << 28) + 1).is_ok());
    for length in [(1 << 30) - 1, 1 << 30, (1 << 30) + 1] {
        assert_eq!(high.check_len(length).is_ok(), length <= 1 << 30);
    }
}

#[test]
fn genesis_and_patch_manifest_vectors() {
    let scratch = Scratch::new();
    let store = Store::open(scratch.join("vectors")).unwrap();
    let mut weights = Weights::zero(Config::nacre_tiny()).unwrap();
    let genesis = store.ingest(&weights).unwrap();
    assert_eq!(genesis.stats().encoded_bytes, 24202);
    assert_eq!(
        hex(&genesis.model_hash()),
        "9e757cede46685c8a001911521088b92a4fddf5a99317fe211e17372ff5fa17f"
    );
    for name in ["embed_tokens.weight", "norm.weight", "lm_head.weight"] {
        weights.tensor_mut(name).unwrap()[0] = 1.0;
    }
    let patch = store.ingest(&weights).unwrap();
    assert_eq!(patch.stats().encoded_bytes, 24202);
    assert_eq!(
        hex(&patch.model_hash()),
        "8fdf0cdc1fe71b4a66ce2941d45db5f23c9cfd0b776fbb6515b951fa7bee753a"
    );
    let mut malformed = patch.encode().unwrap();
    malformed.push(0);
    assert!(Manifest::decode(&malformed).is_err());
    malformed.truncate(10);
    assert!(Manifest::decode(&malformed).is_err());
}

#[test]
fn pinned_configuration_projection_matches_release_templates() {
    let config = Config::nacre_historical();
    let f32_config = project_config(&config, Codec::F32).unwrap();
    assert_eq!(f32_config["model_type"], "glm5_next_text");
    assert_eq!(f32_config["dtype"], "float32");
    assert_eq!(f32_config["num_hidden_layers"], 45);
    assert_eq!(f32_config["hidden_size"], 2048);
    assert_eq!(f32_config["n_routed_experts"], 32);
    assert_eq!(f32_config["layer_types"].as_array().unwrap().len(), 45);
    assert!(f32_config.get("quantization_config").is_none());
    assert!(f32_config.get("vision_config").is_none());
    let table = config.tensor_table().unwrap();
    let mapping = projection::tensor_mapping(&config, &table).unwrap();
    assert_eq!(mapping.len(), 5399);
    assert_eq!(mapping[0].shape, [154880, 2048]);
    assert!(
        mapping
            .iter()
            .any(|mapping| mapping.name == "model.language_model.layers.45.eh_proj.weight")
    );
    let path = root().join(".local/inputs/config.json");
    if !path.exists() {
        eprintln!("skipping pinned release configuration comparison (input missing)");
        return;
    }
    let raw =
        folder::read_pinned_file(&path, REFERENCE_CONFIG_LENGTH, REFERENCE_CONFIG_SHA256).unwrap();
    let reference: Value = serde_json::from_slice(&raw).unwrap();
    let text = reference["text_config"].as_object().unwrap();
    let projected = f32_config.as_object().unwrap();
    assert_eq!(projected.len(), text.len() + 1);
    let replacements = [
        "dtype",
        "hidden_size",
        "intermediate_size",
        "kv_lora_rank",
        "linear_attn_config",
        "moe_intermediate_size",
        "n_routed_experts",
        "num_attention_heads",
        "num_key_value_heads",
        "q_lora_rank",
        "index_n_heads",
    ];
    for (key, value) in text {
        assert!(projected.contains_key(key), "missing release key {key}");
        if !replacements.contains(&key.as_str()) {
            assert_eq!(projected[key], *value, "release key {key}");
        }
    }
    let exclusion_set = reference["quantization_config"]["modules_to_not_convert"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .filter(|name| !name.starts_with("visual") && *name != "model.visual")
        .map(|name| {
            if let Some(suffix) = name.strip_prefix("model.") {
                format!("model.language_model.{suffix}")
            } else {
                name.to_owned()
            }
        })
        .collect::<BTreeSet<_>>();
    assert_eq!(projection::exclusions(&config), exclusion_set);
    let fp8_config = project_config(&config, Codec::Fp8).unwrap();
    assert_eq!(fp8_config["dtype"], reference["text_config"]["dtype"]);
    for field in [
        "activation_scheme",
        "fmt",
        "quant_method",
        "weight_block_size",
    ] {
        assert_eq!(
            fp8_config["quantization_config"][field],
            reference["quantization_config"][field]
        );
    }
}

#[test]
fn production_dense_and_mtp_width_projection() {
    use nacre_model::GrowthAxis::*;
    let mut config = Config::nacre()
        .grown(None, Residual, 768)
        .unwrap()
        .grown(Some(nacre_model::Block::Main(0)), BlockWidth, 768)
        .unwrap()
        .grown(Some(nacre_model::Block::Main(0)), KdaChannels, 128)
        .unwrap()
        .grown(Some(nacre_model::Block::Main(3)), KeyChannels, 192)
        .unwrap()
        .grown(Some(nacre_model::Block::Mtp), MlaHeads, 6)
        .unwrap();
    config.layers[0].feed_forward = FeedForward::Dense {
        width: config.d + 16,
    };
    let FeedForward::Moe { width, slots } = &mut config.mtp.feed_forward else {
        unreachable!()
    };
    *width += 16;
    slots.push(ExpertSlot {
        id: 600,
        enabled: false,
    });
    let table = config.tensor_table().unwrap();
    let mapping = projection::tensor_mapping(&config, &table).unwrap();
    let shape = |name| &mapping.iter().find(|m| m.name == name).unwrap().shape;
    assert_eq!(
        shape("model.language_model.embed_tokens.weight"),
        &[154880, 768]
    );
    assert_eq!(
        shape("model.language_model.layers.0.mlp.gate_proj.weight"),
        &[1552, 768]
    );
    assert_eq!(
        shape("model.language_model.layers.1.mlp.gate_proj.weight"),
        &[1536, 512]
    );
    assert_eq!(
        shape("model.language_model.layers.3.mlp.experts.0.down_proj.weight"),
        &[512, 512]
    );
    assert_eq!(
        shape("model.language_model.layers.3.mlp.gate.weight"),
        &[32, 512]
    );
    assert_eq!(
        shape("model.language_model.layers.3.self_attn.kv_b_proj.weight"),
        &[1280, 128]
    );
    assert_eq!(
        shape("model.language_model.layers.16.self_attn.q_b_proj.weight"),
        &[768, 256]
    );
    assert_eq!(
        shape("model.language_model.layers.16.mlp.experts.32.gate_proj.weight"),
        &[528, 512]
    );
    assert_eq!(projection::padding_experts(&config).count(), 0);
    let layer_map = projection::layer_map(&config).unwrap();
    assert_eq!(
        layer_map.as_slice()[16].rows.as_slice()[32],
        Row {
            slot: 600,
            enabled: false
        }
    );
    let projected = project_config(&config, Codec::F32).unwrap();
    assert_eq!(projected["hidden_size"], 768);
    assert_eq!(projected["intermediate_size"], 1552);
    assert_eq!(projected["moe_intermediate_size"], 528);
    assert_eq!(projected["n_routed_experts"], 33);
    assert_eq!(projected["qk_nope_head_dim"], 192);
    assert_eq!(projected["num_key_value_heads"], 6);
    assert_eq!(projected["linear_attn_config"]["head_dim"], 128);
    assert_eq!(projected["nacre_adapter"]["rms_divisors"]["residual"], 512);
}

fn tensor(folder: &Path, name: &str) -> (Dtype, Vec<usize>, Vec<u8>) {
    let map = shard::tensor_index_map(&fs::read(folder.join(TENSOR_INDEX_FILE)).unwrap());
    let bytes = fs::read(folder.join(&map[name])).unwrap();
    let checkpoint = SafeTensors::deserialize(&bytes).unwrap();
    let view = checkpoint.tensor(name).unwrap();
    (view.dtype(), view.shape().to_vec(), view.data().to_vec())
}
fn words(bytes: &[u8]) -> Vec<u32> {
    bytes
        .as_chunks::<4>()
        .0
        .iter()
        .map(|&word| u32::from_le_bytes(word))
        .collect()
}

#[test]
fn zero_f32_roundtrip_deterministic_files_and_shards() {
    let Some(tokenizers) = tokenizer_dir() else {
        return;
    };
    let scratch = Scratch::new();
    let weights = Weights::zero(Config::nacre_tiny()).unwrap();
    let version = pin(&scratch, &weights);
    let release = *version.release();
    let first = scratch.join("first");
    let second = scratch.join("second");
    let index = export(&first, &version, &tokenizers, options(Codec::F32)).unwrap();
    let another = export(&second, &version, &tokenizers, options(Codec::F32)).unwrap();
    assert_eq!(index, another);
    assert_eq!(read_index(&first).unwrap(), index);
    verify_files(&first, &index).unwrap();
    assert_eq!(
        fs::read(first.join(index.filename())).unwrap(),
        fs::read(second.join(index.filename())).unwrap()
    );
    let mut shard_count = 0;
    let mut tensor_count = 0;
    for record in index.files.as_slice() {
        let path = record.path.as_str();
        let bytes = fs::read(first.join(path)).unwrap();
        assert_eq!(bytes.len() as u64, record.length);
        assert_eq!(h(HashContext::ExportFile, &bytes), record.digest);
        assert_eq!(bytes, fs::read(second.join(path)).unwrap());
        if path.ends_with(".safetensors") {
            shard_count += 1;
            let shard = SafeTensors::deserialize(&bytes).unwrap();
            tensor_count += shard.len();
            for (_, view) in shard.iter() {
                assert_eq!(view.dtype(), Dtype::F32);
            }
        }
    }
    assert!(shard_count >= 2);
    assert_eq!(tensor_count, weights.table().len());
    let imported = readback(&first, &release).unwrap();
    assert_eq!(imported.manifest, version.manifest().encode().unwrap());
    assert_eq!(imported.index.id(), index.id());
    same_bits(&weights, &imported.weights);
}

#[test]
fn pinned_input_lengths_and_digests_without_bundle() -> Result<()> {
    // Each digest is for a file filled with ASCII 'x' at the pinned length.
    let cases = [
        (
            "tokenizer.json",
            20_217_442,
            "e137f3123c8b9fe3c763f43a6da33d82ce9ad63a91a8e6ac88cc4c1cc7349216",
        ),
        (
            "tokenizer_config.json",
            761,
            "f569d3ed8e4787d890b008535bdb92da2728b8986a4ee517df1a43155927cdc6",
        ),
        (
            "chat_template.jinja",
            10_950,
            "bffd2f194ae903f17a540fbd55a53ebf0e482feab67eb0ec0901c8ded6f80724",
        ),
        (
            "config.json",
            69_416,
            "3b46e15c95d45a117e96da4bdd03c47015c8d9ef8ea71f9afab270db6e239319",
        ),
    ];
    assert_eq!(
        folder::tokenizer_lengths()
            .filter(|(name, _)| *name != "TOKENIZER-LICENSE")
            .chain([(CONFIG_FILE, REFERENCE_CONFIG_LENGTH)])
            .collect::<Vec<_>>(),
        cases.map(|(name, length, _)| (name, length))
    );
    let scratch = Scratch::new();
    for (name, length, digest) in cases {
        let path = scratch.join(name);
        let size = length as usize;
        let mut bytes = vec![b'x'; size + 1];

        for (case, input_size) in [("short", size - 1), ("long", size + 1)] {
            fs::write(&path, &bytes[..input_size])?;
            let result = folder::read_pinned_file(&path, length, digest);
            assert!(
                matches!(result, Err(Error::Invalid("export file length"))),
                "{name}: {case} file must fail the length check"
            );
        }

        fs::write(&path, &bytes[..size])?;
        let actual = folder::read_pinned_file(&path, length, digest)
            .unwrap_or_else(|error| panic!("{name}: exact file was rejected: {error}"));
        assert!(actual == bytes[..size], "{name}: exact file bytes differ");

        let reader = fs::File::open(&path)?;
        let result = folder::read_exact_file_before_eof_check(reader, length, || {
            fs::OpenOptions::new()
                .append(true)
                .open(&path)?
                .write_all(b"x")
        });
        assert!(
            matches!(result, Err(Error::Invalid("export file length changed"))),
            "{name}: growth during the read must fail the EOF check"
        );
        bytes[0] = b'y';
        fs::write(&path, &bytes[..size])?;
        let result = folder::read_pinned_file(&path, length, digest);
        assert!(
            matches!(result, Err(Error::Invalid("pinned file SHA-256 or length"))),
            "{name}: different content at the pinned length must fail the digest check"
        );
    }
    Ok(())
}

#[cfg(windows)]
#[test]
fn win_tokenizer_source_accepts_junction_and_short_directory_name() -> Result<()> {
    use nacre_host::windows::files::{
        Directory, Name, UNTRUSTED_MOUNT_POINT, is_untrusted_mount_point,
        redirection_trust_enforced,
    };

    // Redirection Guard, which Windows OpenSSH sessions enforce, refuses to
    // traverse a junction that a non-administrator made (error 448). The
    // refusal must name that, not pass the bare OS text through.
    fn untrusted(result: Result<()>) {
        match result {
            Err(Error::Io(error)) => {
                assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
                assert_eq!(error.to_string(), UNTRUSTED_MOUNT_POINT);
                let source = error
                    .get_ref()
                    .and_then(|inner| inner.source())
                    .and_then(|inner| inner.downcast_ref::<std::io::Error>())
                    .expect("the OS refusal as the source");
                assert!(is_untrusted_mount_point(source), "{source:?}");
            }
            other => panic!("expected the Redirection Guard refusal, got {other:?}"),
        }
    }

    let artifacts = tokenizer_dir().expect("pinned tokenizer files");
    let fixture_root = PathBuf::from(
        std::env::var_os("NACRE_TEST_FILE_ROOT").expect("NTFS fixture root with 8.3 name creation"),
    );
    let scratch = Scratch::new_in(&fixture_root);
    let leaf = "original tokenizer source";
    let source = scratch.join(leaf);
    let junction = scratch.join("tokenizer junction");
    fs::create_dir(&source)?;
    for (name, _) in folder::tokenizer_lengths().filter(|(name, _)| *name != "TOKENIZER-LICENSE") {
        fs::copy(artifacts.join(name), source.join(name))?;
    }
    let output = std::process::Command::new("pwsh")
        .args(["-NonInteractive", "-NoProfile", "-Command",
               "$ErrorActionPreference = 'Stop'; New-Item -ItemType Junction -Path $env:NACRE_EXPORT_TEST_JUNCTION -Target $env:NACRE_EXPORT_TEST_SOURCE | Out-Null"])
        .env("NACRE_EXPORT_TEST_SOURCE", &source)
        .env("NACRE_EXPORT_TEST_JUNCTION", &junction)
        .output()?;
    assert!(output.status.success(), "{output:?}");
    let alias = windows_short_name(&source)?;
    let alias_text = alias.to_str().expect("ASCII NTFS alias");
    let (stem, extension) = alias_text.split_once('.').unwrap_or((alias_text, ""));
    assert!(
        alias_text.is_ascii() && (1..=8).contains(&stem.len()) && extension.len() <= 3,
        "enable 8.3 name creation on the fixture volume, observed {alias:?}"
    );
    let alias = scratch.0.join(alias);
    assert_eq!(fs::canonicalize(&alias)?, fs::canonicalize(&source)?);

    // The OS decides whether this junction is trusted: the test account made
    // it, and nacre reads the source with plain file calls.
    let enforced = redirection_trust_enforced()?;
    let trusted = match fs::symlink_metadata(junction.join("tokenizer.json")) {
        Ok(_) => true,
        Err(error) if is_untrusted_mount_point(&error) => {
            assert!(
                enforced,
                "untrusted junction without Redirection Guard: {error}"
            );
            false
        }
        Err(error) => return Err(error.into()),
    };
    if !trusted {
        log_line(
            "note: Redirection Guard is enforced and this account's junction is untrusted, \
             so the junction case checks its refusal instead of its acceptance",
        );
    }

    let inputs = [("junction", &junction), ("short", &alias)];
    let directory = Directory::open(&scratch.0)?;
    for (label, input) in inputs {
        let destination = scratch.join(label);
        directory.create_private_child(&Name::text(label)?)?;
        if label == "junction" && !trusted {
            untrusted(folder::copy_tokenizers(
                input,
                &destination,
                &mut |_| Ok(()),
            ));
            assert_eq!(fs::read_dir(&destination)?.count(), 0);
            assert!(folder::collect_files(input).is_err());
            continue;
        }
        folder::copy_tokenizers(input, &destination, &mut |_| Ok(()))?;
        for (name, _) in
            folder::tokenizer_lengths().filter(|(name, _)| *name != "TOKENIZER-LICENSE")
        {
            assert_eq!(
                fs::read(destination.join(name))?,
                fs::read(source.join(name))?
            );
        }
        assert!(folder::collect_files(input).is_err());
    }
    let bad_file = source.join("tokenizer.json");
    let mut invalid = fs::read(&bad_file)?;
    let last = invalid.last_mut().unwrap();
    *last ^= 1;
    fs::write(&bad_file, invalid)?;
    let destination = scratch.join("bad");
    directory.create_private_child(&Name::text("bad")?)?;
    for (label, input) in inputs {
        let result = folder::copy_tokenizers(input, &destination, &mut |_| Ok(()));
        if label == "junction" && !trusted {
            untrusted(result);
        } else {
            assert!(matches!(
                result,
                Err(Error::Invalid("pinned file SHA-256 or length"))
            ));
        }
        assert_eq!(fs::read_dir(&destination)?.count(), 0);
    }
    fs::remove_dir(&junction)?;
    Ok(())
}

#[test]
fn export_checks_tokenizer_pins_before_writing() -> Result<()> {
    let Some(tokenizers) = tokenizer_dir() else {
        return Ok(());
    };
    let scratch = Scratch::new();
    let source = scratch.join("tokenizers");
    fs::create_dir(&source)?;
    for name in &folder::TOKENIZER_FILES[..3] {
        fs::copy(tokenizers.join(name), source.join(name))?;
    }
    let version = pin(&scratch, &Weights::zero(Config::nacre_tiny()).unwrap());
    let destination = scratch.join("export");
    let name = "tokenizer_config.json";
    let path = source.join(name);
    let original = fs::read(&path)?;
    let mut invalid_digest = original.clone();
    invalid_digest[0] ^= 1;
    for (bytes, message) in [
        (&original[..original.len() - 1], "export file length"),
        (&[original.as_slice(), b"x"].concat(), "export file length"),
        (&invalid_digest, "pinned file SHA-256 or length"),
    ] {
        fs::write(&path, bytes)?;
        let result = export_with(
            &destination,
            &version,
            &source,
            options(Codec::F32),
            |event| {
                assert_ne!(event, ExportStage::File(name, FileStage::Created));
                Ok(())
            },
        );
        assert!(matches!(result, Err(Error::Invalid(actual)) if actual == message));
        assert!(!destination.exists());
    }
    fs::write(&path, &original)?;
    let index = export_with(
        &destination,
        &version,
        &source,
        options(Codec::F32),
        |event| {
            if event == ExportStage::File(name, FileStage::Created) {
                fs::write(&path, &invalid_digest)?;
            }
            Ok(())
        },
    )?;
    assert_eq!(fs::read(destination.join(name))?, original);
    verify_files(&destination, &index)?;
    Ok(())
}

fn hetero_config() -> Config {
    let mut config = Config::nacre_tiny();
    let FeedForward::Moe { width, slots } = &mut config.layers[1].feed_forward else {
        unreachable!()
    };
    *width = 32;
    *slots = [0, 7, 10, 11, 20, 255, 256, 288, 400, 900]
        .into_iter()
        .map(|id| ExpertSlot {
            id,
            enabled: id != 256,
        })
        .collect();
    let FeedForward::Moe { width, slots } = &mut config.mtp.feed_forward else {
        unreachable!()
    };
    *width = 48;
    slots.push(ExpertSlot {
        id: 700,
        enabled: false,
    });
    config
}

#[test]
fn heterogeneous_f32_roundtrip_preserves_all_bits_and_true_geometry() {
    let Some(tokenizers) = tokenizer_dir() else {
        return;
    };
    let scratch = Scratch::new();
    let mut weights = nonzero(hetero_config());
    weights.tensor_mut("embed_tokens.weight").unwrap()[0] = -0.0;
    weights.tensor_mut("embed_tokens.weight").unwrap()[1] = f32::from_bits(1);
    weights.tensor_mut("lm_head.weight").unwrap()[0] = f32::from_bits(0x807f_ffff);
    weights
        .tensor_mut("layers.1.mlp.experts.255.down_proj.weight")
        .unwrap()[0] = -0.0;
    weights.append_bypassed_layers(1).unwrap(); // MTP moves to physical layer 5.
    let version = pin(&scratch, &weights);
    let release = *version.release();
    let folder = scratch.join("hetero");
    let index = export(&folder, &version, &tokenizers, options(Codec::F32)).unwrap();
    assert_eq!(index.mapping.as_slice()[1].rows.as_slice()[5].slot, 255);
    assert!(!index.mapping.as_slice()[1].rows.as_slice()[6].enabled);
    assert!(!index.mapping.as_slice()[2].bypass);
    assert!(index.mapping.as_slice()[4].bypass);
    assert_eq!(index.mapping.as_slice()[5].rows.as_slice()[12].slot, 700);
    let config: Value =
        serde_json::from_slice(&fs::read(folder.join(CONFIG_FILE)).unwrap()).unwrap();
    assert_eq!(config["moe_intermediate_size"], 48);
    assert_eq!(config["n_routed_experts"], 13);
    assert_eq!(config["num_hidden_layers"], 5);
    let prefix = "model.language_model.layers.1.mlp";
    let (dtype, shape, raw) = tensor(&folder, &format!("{prefix}.experts.5.down_proj.weight"));
    assert_eq!(dtype, Dtype::F32);
    assert_eq!(shape, [16, 48]);
    let original = weights
        .tensor("layers.1.mlp.experts.255.down_proj.weight")
        .unwrap();
    for (row, old) in words(&raw)
        .as_chunks::<48>()
        .0
        .iter()
        .zip(original.as_chunks::<32>().0)
    {
        assert!(row[..32].iter().zip(old).all(|(&a, b)| a == b.to_bits()));
        assert_eq!(&row[32..], &[0; 16]);
    }
    let (_, shape, raw) = tensor(&folder, &format!("{prefix}.gate.weight"));
    assert_eq!(shape, [13, 16]);
    assert_eq!(&words(&raw)[10 * 16..], &[0; 48]);
    let (_, shape, raw) = tensor(&folder, &format!("{prefix}.gate.e_score_correction_bias"));
    assert_eq!(shape, [13]);
    assert_eq!(&words(&raw)[10..], &[0; 3]);
    let (_, shape, raw) = tensor(&folder, &format!("{prefix}.experts.12.gate_proj.weight"));
    assert_eq!(shape, [48, 16]);
    assert!(raw.iter().all(|&b| b == 0));
    let (_, _, raw) = tensor(&folder, "model.language_model.layers.5.eh_proj.weight");
    assert!(
        words(&raw)
            .iter()
            .zip(weights.tensor("mtp.eh_proj.weight").unwrap())
            .all(|(&a, b)| a == b.to_bits())
    );
    same_bits(&weights, &readback(&folder, &release).unwrap().weights);

    let fp8_folder = scratch.join("hetero-fp8");
    let fp8_index = export(&fp8_folder, &version, &tokenizers, options(Codec::Fp8)).unwrap();
    verify_files(&fp8_folder, &fp8_index).unwrap();
    let name = format!("{prefix}.experts.5.down_proj.weight");
    let (dtype, shape, raw) = tensor(&fp8_folder, &name);
    assert_eq!(dtype, Dtype::F8_E4M3);
    assert_eq!(shape, [16, 48]);
    let mut padded = vec![0.0; 16 * 48];
    for (row, old) in padded
        .as_chunks_mut::<48>()
        .0
        .iter_mut()
        .zip(original.as_chunks::<32>().0)
    {
        row[..32].copy_from_slice(old);
    }
    let encoded = quantize_fp8(&padded, 16, 48).unwrap();
    assert_eq!(raw, encoded.codes);
    let (_, shape, raw) = tensor(
        &fp8_folder,
        &format!("{prefix}.experts.5.down_proj.weight_scale_inv"),
    );
    assert_eq!(shape, [1, 1]);
    assert_eq!(words(&raw), [encoded.scales[0].to_bits()]);
    let (_, _, raw) = tensor(
        &fp8_folder,
        &format!("{prefix}.experts.12.gate_proj.weight"),
    );
    assert!(raw.iter().all(|&b| b == 0));
    let (_, shape, raw) = tensor(
        &fp8_folder,
        &format!("{prefix}.experts.12.gate_proj.weight_scale_inv"),
    );
    assert_eq!(shape, [1, 1]);
    assert_eq!(words(&raw), [1.0f32.to_bits()]);

    // A changed padding bit is still invalid even if the altered derivative
    // has its own correctly recomputed file digest and index ID.
    let pad_name = format!("{prefix}.experts.12.gate_proj.weight");
    let map = shard::tensor_index_map(&fs::read(folder.join(TENSOR_INDEX_FILE)).unwrap());
    let shard_name = &map[&pad_name];
    let shard_path = folder.join(shard_name);
    let mut bytes = fs::read(&shard_path).unwrap();
    let header_size = u64::from_le_bytes(bytes[..8].try_into().unwrap()) as usize;
    let header: Value = serde_json::from_slice(&bytes[8..8 + header_size]).unwrap();
    let offset = header[&pad_name]["data_offsets"][0].as_u64().unwrap() as usize;
    bytes[8 + header_size + offset + 3] = 0x80;
    fs::write(shard_path, bytes).unwrap();
    let changed = rewrite_file_record(&folder, &index, shard_name);
    verify_files(&folder, &changed).unwrap();
    assert!(readback(&folder, &release).is_err());
}

#[test]
fn fp8_exports_match_rule_and_are_deterministic() {
    let Some(tokenizers) = tokenizer_dir() else {
        return;
    };
    let scratch = Scratch::new();
    let weights = nonzero(Config::nacre_tiny());
    let version = pin(&scratch, &weights);
    let release = *version.release();
    let folder = scratch.join("fp8");
    let second = scratch.join("fp8-again");
    let index = export(&folder, &version, &tokenizers, options(Codec::Fp8)).unwrap();
    let second_index = export(&second, &version, &tokenizers, options(Codec::Fp8)).unwrap();
    assert_eq!(index, second_index);
    verify_files(&folder, &index).unwrap();
    for file in index.files.as_slice() {
        assert_eq!(
            fs::read(folder.join(file.path.as_str())).unwrap(),
            fs::read(second.join(file.path.as_str())).unwrap()
        );
    }
    assert!(readback(&folder, &release).is_err());
    let map = shard::tensor_index_map(&fs::read(folder.join(TENSOR_INDEX_FILE)).unwrap());
    let physical = projection::tensor_mapping(weights.config(), weights.table()).unwrap();
    let exclusions = projection::exclusions(weights.config());
    let mut count = 0;
    for (physical, (spec, source)) in physical
        .iter()
        .zip(weights.table().iter().zip(weights.tensors()))
    {
        let name = &physical.name;
        let quantized = projection::quantized(name, &physical.shape, &exclusions);
        let scale = name
            .strip_suffix(".weight")
            .map(|prefix| format!("{prefix}.weight_scale_inv"));
        if quantized {
            count += 1;
            let scale = scale.unwrap();
            assert_eq!(map[name], map[&scale]);
            let expected = quantize_fp8(source, spec.shape[0], spec.shape[1]).unwrap();
            let (dtype, shape, bytes) = tensor(&folder, name);
            assert_eq!(dtype, Dtype::F8_E4M3);
            assert_eq!(shape, spec.shape);
            assert_eq!(bytes, expected.codes);
            let (dtype, shape, bytes) = tensor(&folder, &scale);
            assert_eq!(dtype, Dtype::F32);
            assert_eq!(shape, expected.scale_shape);
            assert!(
                words(&bytes)
                    .iter()
                    .zip(&expected.scales)
                    .all(|(&a, b)| a == b.to_bits())
            );
        } else {
            assert!(scale.is_none_or(|scale| !map.contains_key(&scale)));
            // Avoid repeatedly reading the large singleton vocabulary shards.
            if spec.count <= 10000 {
                let (dtype, shape, bytes) = tensor(&folder, name);
                assert_eq!(dtype, Dtype::F32);
                assert_eq!(shape, spec.shape);
                assert!(
                    words(&bytes)
                        .iter()
                        .zip(source)
                        .all(|(&a, b)| a == b.to_bits())
                );
            }
        }
    }
    assert!(count > 0);
    assert_eq!(map.len(), weights.table().len() + count);
}

fn rewrite_file_record(folder: &Path, index: &ExportIndex, path: &str) -> ExportIndex {
    let mut altered = index.clone();
    let mut records = altered.files.into_inner();
    let record = records
        .iter_mut()
        .find(|record| record.path.as_str() == path)
        .unwrap();
    let bytes = fs::read(folder.join(path)).unwrap();
    record.digest = h(HashContext::ExportFile, &bytes);
    record.length = bytes.len() as u64;
    altered.files = List::new(records).unwrap();
    fs::write(folder.join(altered.filename()), altered.encode_to_vec()).unwrap();
    altered
}

#[test]
fn import_accepts_equivalent_physical_encoding() {
    let Some(tokenizers) = tokenizer_dir() else {
        return;
    };
    let scratch = Scratch::new();
    let weights = nonzero(hetero_config());
    let version = pin(&scratch, &weights);
    let folder = scratch.join("export");
    let index = export(
        &folder,
        &version,
        &tokenizers,
        ExportOptions::new(Codec::F32),
    )
    .unwrap();

    let mut bytes = fs::read(folder.join(CONFIG_FILE)).unwrap();
    bytes.push(b' ');
    fs::write(folder.join(CONFIG_FILE), &bytes).unwrap();
    assert!(readback(&folder, version.release()).is_err());
    let index = rewrite_file_record(&folder, &index, CONFIG_FILE);
    let imported = readback(&folder, version.release()).unwrap();
    assert_eq!(imported.index, index);
    assert_eq!(imported.manifest, version.manifest().encode().unwrap());
    same_bits(&weights, &imported.weights);

    let old_name = shard::shard_name(0, 1);
    let source = fs::read(folder.join(&old_name)).unwrap();
    let source = SafeTensors::deserialize(&source).unwrap();
    let mut tensors = source.tensors();
    tensors.sort_by(|(a, _), (b, _)| b.cmp(a));
    let shards = ["weights-a.safetensors", "weights-b.safetensors"];
    let mut map = BTreeMap::new();
    let mut total_size = 0;
    for (number, path) in shards.iter().enumerate() {
        let mut header = BTreeMap::new();
        let mut payload = Vec::new();
        for (name, tensor) in tensors.iter().skip(number).step_by(shards.len()) {
            let start = payload.len();
            payload.extend_from_slice(tensor.data());
            header.insert(
                name.clone(),
                json!({
                    "dtype": tensor.dtype(),
                    "shape": tensor.shape(),
                    "data_offsets": [start, payload.len()],
                }),
            );
            map.insert(name.clone(), path);
        }
        total_size += payload.len();
        let mut header = serde_json::to_vec_pretty(&header).unwrap();
        header.resize(header.len().next_multiple_of(8) + 8, b' ');
        let mut raw = (header.len() as u64).to_le_bytes().to_vec();
        raw.extend_from_slice(&header);
        raw.extend_from_slice(&payload);
        fs::write(folder.join(path), raw).unwrap();
    }
    fs::remove_file(folder.join(&old_name)).unwrap();
    let tensor_index = json!({"weight_map": map, "metadata": {"total_size": total_size}});
    fs::write(
        folder.join(TENSOR_INDEX_FILE),
        serde_json::to_vec_pretty(&tensor_index).unwrap(),
    )
    .unwrap();
    fs::remove_file(folder.join(INDEX_FILE)).unwrap();
    let index = ExportIndex {
        files: List::new(folder::collect_files(&folder).unwrap()).unwrap(),
        ..index
    };
    let wire = index.encode_to_vec();
    fs::write(folder.join(INDEX_FILE), &wire).unwrap();
    let mut records = index.files.as_slice().iter();
    ExportIndex::visit_published_files(
        wire.as_slice(),
        wire.len() as u64,
        ObjectLimit::INITIAL,
        version.release(),
        version.manifest(),
        |record| {
            assert_eq!(records.next(), Some(&record));
            Ok(())
        },
    )
    .unwrap();
    assert_eq!(records.next(), None);
    let imported = readback(&folder, version.release()).unwrap();
    assert_eq!(imported.index, index);
    same_bits(&weights, &imported.weights);
}

#[test]
fn import_checks_profile_counts_before_mapping_records() {
    let scratch = Scratch::new();
    let weights = Weights::zero(Config::nacre_tiny()).unwrap();
    let version = pin(&scratch, &weights);
    let folder = scratch.join("layout");
    fs::create_dir(&folder).unwrap();
    fs::write(
        folder.join(MANIFEST_FILE),
        version.manifest().encode().unwrap(),
    )
    .unwrap();

    let release = version.release();
    let mut prefix = 1u16.to_le_bytes().to_vec();
    prefix.extend_from_slice(&release.encode());
    prefix.extend_from_slice(&[0, 1, b'1', 0, 0]); // Published F32, Full.
    let store = Store::open(scratch.join("target")).unwrap();
    for (counts, expected) in [
        (vec![6], "export layer count differs from manifest"),
        (
            vec![5, 0, 0, 0, 0, 0, 1],
            "export row count differs from manifest",
        ),
        (
            vec![5, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 9],
            "export row count differs from manifest",
        ),
    ] {
        let mut wire = prefix.clone();
        wire.extend_from_slice(&counts);
        wire.extend_from_slice(&[0xff; 64]); // Invalid following records must remain unread.
        fs::write(folder.join(INDEX_FILE), wire).unwrap();
        let result = import_f32(&folder, &store, release, ObjectLimit::INITIAL, |_| Ok(()));
        assert!(
            matches!(result, Err(Error::Invalid(msg)) if msg == expected),
            "{result:?}"
        );
    }
}

#[test]
fn import_rejects_tampering_even_with_rehashed_file_records() {
    let Some(tokenizers) = tokenizer_dir() else {
        return;
    };
    let scratch = Scratch::new();
    let weights = Weights::zero(Config::nacre_tiny()).unwrap();
    let version = pin(&scratch, &weights);
    let release = *version.release();
    let folder = scratch.join("export");
    let index = export(&folder, &version, &tokenizers, options(Codec::F32)).unwrap();
    let path = shard::shard_name(0, index.files.as_slice().len() - FIXED_FILES.len());
    let original = fs::read(folder.join(&path)).unwrap();
    let mut bytes = original.clone();
    let last = bytes.len() - 1;
    bytes[last] ^= 0x80; // +0 -> -0, still finite and the same numerical value.
    fs::write(folder.join(&path), &bytes).unwrap();
    assert!(verify_files(&folder, &index).is_err());
    assert!(readback(&folder, &release).is_err());
    let changed = rewrite_file_record(&folder, &index, &path);
    verify_files(&folder, &changed).unwrap(); // only checks the published derivative's raw bytes
    assert!(readback(&folder, &release).is_err()); // canonical digest differs
    fs::write(folder.join(&path), original).unwrap();
    fs::write(folder.join(index.filename()), index.encode_to_vec()).unwrap();
    let mut wrong = index.clone();
    let mut map = wrong.mapping.into_inner();
    map[1].bypass = true;
    wrong.mapping = List::new(map).unwrap();
    fs::write(folder.join(wrong.filename()), wrong.encode_to_vec()).unwrap();
    assert!(readback(&folder, &release).is_err());
    fs::write(folder.join(index.filename()), index.encode_to_vec()).unwrap();
    fs::write(folder.join("extra"), [1]).unwrap();
    assert!(readback(&folder, &release).is_err());
    fs::remove_file(folder.join("extra")).unwrap();
    {
        let copied = scratch.join("config-copy");
        fs::rename(folder.join(CONFIG_FILE), &copied).unwrap();
        #[cfg(unix)]
        let linked = {
            std::os::unix::fs::symlink(&copied, folder.join(CONFIG_FILE)).unwrap();
            true
        };
        #[cfg(windows)]
        let linked = windows_symlink(
            "import_rejects_tampering_even_with_rehashed_file_records, symlinked config",
            std::os::windows::fs::symlink_file(&copied, folder.join(CONFIG_FILE)),
        )
        .unwrap();
        if linked {
            assert!(verify_files(&folder, &index).is_err());
            assert!(readback(&folder, &release).is_err());
            fs::remove_file(folder.join(CONFIG_FILE)).unwrap();
        }
        fs::rename(copied, folder.join(CONFIG_FILE)).unwrap();
    }
    same_bits(&weights, &readback(&folder, &release).unwrap().weights);
}

#[test]
fn incomplete_export_is_removed_and_existing_destination_is_preserved() {
    let scratch = Scratch::new();
    let weights = Weights::zero(Config::nacre_tiny()).unwrap();
    let version = pin(&scratch, &weights);
    let invalid = scratch.join("bad-tokenizer");
    fs::create_dir(&invalid).unwrap();
    fs::write(invalid.join("tokenizer.json"), b"wrong").unwrap();
    let dest = scratch.join("export");
    assert!(export(&dest, &version, &invalid, options(Codec::F32)).is_err());
    assert!(!dest.exists());
    fs::create_dir(&dest).unwrap();
    fs::write(dest.join("keep"), b"original").unwrap();
    assert!(export(&dest, &version, invalid, options(Codec::F32)).is_err());
    assert_eq!(fs::read(dest.join("keep")).unwrap(), b"original");
}

/// The outside-sandbox reference script consumes these folders and raw logits.
/// Run explicitly with `cargo test -p nacre-export write_reference_fixture -- --ignored --nocapture`.
#[test]
#[ignore = "writes the external Transformers comparison fixture"]
fn write_reference_fixture() {
    let tokenizers = tokenizer_dir().expect("pinned tokenizer files");
    let dest = std::env::var_os("NACRE_EXPORT_FIXTURE_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| root().join(".local/export-reference"));
    fs::create_dir(&dest).expect("new reference fixture directory");
    let weights = nonzero(Config::nacre_tiny());
    let scratch = Scratch::new();
    let version = pin(&scratch, &weights);
    let release = *version.release();
    let f32_index = export(
        dest.join("f32"),
        &version,
        &tokenizers,
        ExportOptions::new(Codec::F32),
    )
    .unwrap();
    let fp8_index = export(dest.join("fp8"), &version, &tokenizers, options(Codec::Fp8)).unwrap();
    same_bits(
        &weights,
        &readback(dest.join("f32"), &release).unwrap().weights,
    );
    let tokens = [42, 1534, 0, 9, 154879, 1000, 1234, 11];
    let output = weights.forward(&tokens).unwrap();
    assert!(output.logits.iter().flatten().any(|&value| value != 0.0));
    for (name, rows) in [("main", output.logits), ("mtp", output.draft_logits)] {
        let mut file =
            BufWriter::new(fs::File::create(dest.join(format!("{name}.logits.f32"))).unwrap());
        for row in rows {
            for value in row {
                file.write_all(&value.to_le_bytes()).unwrap();
            }
        }
        file.flush().unwrap();
    }
    let metadata = json!({"format": 1, "tokens": tokens, "vocab_size": weights.config().v, "model_hash": hex(&release.point.model), "f32_index": hex(&f32_index.id()), "fp8_index": hex(&fp8_index.id())});
    fs::write(
        dest.join("reference.json"),
        json_bytes(metadata.clone()).unwrap(),
    )
    .unwrap();
    println!("reference fixture: {}", dest.display());
    println!("{}", metadata);
}

mod bridge;

#[test]
fn python_format2_batch_export_mapping() {
    let dir = std::env::var_os("NACRE_FORMAT2_FIXTURES").map_or_else(
        || {
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("../../reference/py/tests/fixtures/format2")
        },
        PathBuf::from,
    );
    let manifest =
        Manifest::decode(&fs::read(dir.join("d21.batch.manifest.nbe")).unwrap()).unwrap();
    let config = manifest.config();
    let mapping = crate::projection::layer_map(config).unwrap();
    assert_eq!(
        mapping.encode_to_vec(),
        fs::read(dir.join("d21.batch.layers.nbe")).unwrap()
    );
    let adapter = project_config(config, Codec::F32).unwrap();
    assert_eq!(adapter["hidden_size"], config.h);
    assert_eq!(mapping.as_slice().last().unwrap().layer as usize, config.n);
    let _ = crate::plan(&manifest, ExportOptions::new(Codec::F32)).unwrap();
}

#[test]
fn win_export_no_replace() -> Result<()> {
    let scratch = Scratch::new();
    let destination = scratch.join("published");
    for kind in ["empty directory", "populated directory", "file"] {
        let mut reached_sync = false;
        let result = common_transaction(
            &destination,
            &mut |event| {
                if event == ExportStage::DirectorySynced {
                    reached_sync = true;
                    match kind {
                        "empty directory" => fs::create_dir(&destination)?,
                        "populated directory" => {
                            fs::create_dir(&destination)?;
                            fs::write(destination.join("keep"), b"original")?;
                        }
                        "file" => fs::write(&destination, b"original")?,
                        _ => unreachable!(),
                    }
                }
                assert!(!matches!(
                    event,
                    ExportStage::Renamed | ExportStage::Durable
                ));
                Ok(())
            },
            |stage, progress| folder::write_new(stage, "payload", b"new", progress),
        );
        assert!(reached_sync);
        assert!(
            matches!(&result, Err(Error::Io(error)) if error.kind() == std::io::ErrorKind::AlreadyExists),
            "{result:?}"
        );
        println!("late {kind}, expected refusal, observed {result:?}");
        recover_exports(&scratch.0)?;
        match kind {
            "empty directory" => {
                assert_eq!(fs::read_dir(&destination)?.count(), 0);
                fs::remove_dir(&destination)?;
            }
            "populated directory" => {
                assert_eq!(fs::read(destination.join("keep"))?, b"original");
                assert_eq!(fs::read_dir(&destination)?.count(), 1);
                fs::remove_dir_all(&destination)?;
            }
            "file" => {
                assert_eq!(fs::read(&destination)?, b"original");
                fs::remove_file(&destination)?;
            }
            _ => unreachable!(),
        }
    }
    for alias in [".nacre-export-staging", ".NACRE-EXPORT-STAGING"] {
        assert!(
            common_transaction(
                &scratch.join(alias),
                &mut |_| Ok(()),
                |_, _| -> Result<()> { panic!("reserved staging name reached write") }
            )
            .is_err()
        );
    }
    #[cfg(windows)]
    {
        let bad_parent = scratch.join("substitute");
        let target = scratch.join("target");
        fs::create_dir(&target)?;
        fs::write(target.join("bytes"), b"unchanged")?;
        if windows_symlink(
            "win_export_no_replace, symlinked parent",
            std::os::windows::fs::symlink_dir(&target, &bad_parent),
        )? {
            assert!(folder::safe_file(&bad_parent, "bytes").is_err());
            assert!(
                common_transaction(
                    &bad_parent.join("export"),
                    &mut |_| Ok(()),
                    |_, _| -> Result<()> { panic!("reparse ancestor reached write") }
                )
                .is_err()
            );
            fs::remove_dir(&bad_parent)?;
        }
        if windows_symlink(
            "win_export_no_replace, symlinked leaf",
            std::os::windows::fs::symlink_file(target.join("bytes"), scratch.join("leaf")),
        )? {
            assert!(folder::safe_file(&scratch.0, "leaf").is_err());
            assert!(folder::collect_files(&scratch.0).is_err());
        }
        assert!(folder::safe_file(&target, "BYTES").is_err());
        assert_eq!(fs::read(target.join("bytes"))?, b"unchanged");
        for alias in [
            ".nacre-export-staging.",
            ".nacre-export-staging ",
            "NUL.txt",
            "a:stream",
        ] {
            assert!(
                common_transaction(
                    &scratch.join(alias),
                    &mut |_| Ok(()),
                    |_, _| -> Result<()> { panic!("invalid Windows destination reached write") }
                )
                .is_err(),
                "{alias}"
            );
        }
        let short = windows_short_name(&scratch.join(".nacre-export-staging"))?;
        let ascii_alias = short.to_str().expect("ASCII volume alias");
        let (stem, extension) = ascii_alias.split_once('.').unwrap_or((ascii_alias, ""));
        assert!(
            ascii_alias.is_ascii() && (1..=8).contains(&stem.len()) && extension.len() <= 3,
            "enable NTFS 8.3 creation before the test, observed {short:?}"
        );
        assert_eq!(
            fs::canonicalize(scratch.0.join(&short))?,
            fs::canonicalize(scratch.join(".nacre-export-staging"))?,
        );
        assert!(
            common_transaction(
                &scratch.0.join(short),
                &mut |_| Ok(()),
                |_, _| -> Result<()> { panic!("8.3 staging alias reached write") }
            )
            .is_err()
        );
        let case_dir = PathBuf::from(
            std::env::var_os("NACRE_EXPORT_TEST_CASE_DIR")
                .expect("case-sensitive NTFS test directory"),
        );
        assert_eq!(fs::read(case_dir.join("case"))?, b"lower");
        assert_eq!(fs::read(case_dir.join("CASE"))?, b"upper");
        assert!(folder::collect_files(&case_dir).is_err());
        fs::write(scratch.join("PUBLISHED"), b"case collision")?;
        assert!(
            common_transaction(&destination, &mut |_| Ok(()), |_, _| -> Result<()> {
                panic!("case collision reached write")
            })
            .is_err()
        );
        fs::remove_file(scratch.join("PUBLISHED"))?;
    }
    let mut events = Vec::new();
    let failure = common_transaction(
        &destination,
        &mut |event| {
            events.push(format!("{event:?}"));
            Ok(())
        },
        |stage, progress| {
            folder::write_file_with_sync(
                stage,
                "payload",
                |file| Ok(file.write_all(b"new")?),
                progress,
                |_| Err(std::io::Error::other("injected sync failure")),
            )
        },
    );
    assert!(
        matches!(failure, Err(Error::Io(error)) if error.to_string() == "injected sync failure")
    );
    assert_eq!(
        events,
        [
            "Staged",
            "File(\"payload\", Created)",
            "File(\"payload\", Written)"
        ],
    );
    assert!(!destination.exists());
    recover_exports(&scratch.0)?;
    events.clear();
    common_transaction(
        &destination,
        &mut |event| {
            events.push(format!("{event:?}"));
            Ok(())
        },
        |stage, progress| folder::write_new(stage, "payload", b"new", progress),
    )?;
    assert_eq!(
        events,
        [
            "Staged",
            "File(\"payload\", Created)",
            "File(\"payload\", Written)",
            "File(\"payload\", Synced)",
            "DirectorySynced",
            "Renamed",
            "Durable",
        ]
    );
    assert_eq!(fs::read(destination.join("payload"))?, b"new");
    Ok(())
}

/// Windows makes a symbolic link only for an account with the "Create
/// symbolic links" right (SeCreateSymbolicLinkPrivilege) or in Developer Mode.
/// Without it, the symlink case is skipped with a printed reason. With
/// NACRE_TEST_REQUIRE_SYMLINK set, the missing right fails the test instead.
#[cfg(windows)]
fn windows_symlink(case: &str, link: std::io::Result<()>) -> std::io::Result<bool> {
    const ERROR_PRIVILEGE_NOT_HELD: i32 = 1314;
    match link {
        Ok(()) => Ok(true),
        Err(error) if error.raw_os_error() == Some(ERROR_PRIVILEGE_NOT_HELD) => {
            assert!(
                std::env::var_os("NACRE_TEST_REQUIRE_SYMLINK").is_none(),
                "{case}: NACRE_TEST_REQUIRE_SYMLINK is set, but this account cannot create \
                 symbolic links: {error}"
            );
            log_line(&format!(
                "skipped: {case}: this account cannot create symbolic links ({error}). Grant it \
                 \"Create symbolic links\" (SeCreateSymbolicLinkPrivilege) or turn on Developer \
                 Mode; set NACRE_TEST_REQUIRE_SYMLINK=1 to fail instead of skipping."
            ));
            Ok(false)
        }
        Err(error) => Err(error),
    }
}

/// One line that reaches the log even when the test passes: libtest captures
/// `print!` and `eprint!`, not writes to the stderr handle.
#[cfg(windows)]
fn log_line(line: &str) {
    writeln!(std::io::stderr(), "{line}").unwrap();
}

#[cfg(windows)]
fn windows_short_name(path: &Path) -> std::io::Result<std::ffi::OsString> {
    use std::{io, os::windows::process::CommandExt};

    let output = std::process::Command::new("cmd.exe")
        .raw_arg(r#"/d /v:off /c for %I in ("%NACRE_EXPORT_TEST_SHORT_PATH%") do @echo %~snxI"#)
        .env("NACRE_EXPORT_TEST_SHORT_PATH", path)
        .output()?;
    if !output.status.success() {
        return Err(io::Error::other("could not read NTFS short name"));
    }
    let alias = std::str::from_utf8(&output.stdout)
        .map_err(io::Error::other)?
        .trim();
    Ok(alias.into())
}

#[test]
fn export_inventory_length_and_path_bounds() -> Result<()> {
    let max = index::MAX_FILE_BYTES;
    for (length, expected) in [
        (0, false),
        (1, true),
        (2, true),
        (max - 1, true),
        (max, true),
        (max + 1, false),
    ] {
        let observed = index::inventory_file("nested/a", length);
        println!("length={length} bytes expected={expected} observed={observed}");
        assert_eq!(observed, expected);
    }
    let scratch = Scratch::new();
    for length in [511, 512, 513] {
        let path = format!(
            "{}/{}",
            "nested/".repeat(71) + "leaf",
            "a".repeat(length - 502)
        );
        assert_eq!(path.len(), length);
        let full = scratch.0.join(&path);
        fs::create_dir_all(full.parent().unwrap())?;
        fs::write(full, b"a")?;
        let observed = folder::safe_file(&scratch.0, &path).is_ok();
        println!(
            "path={length} UTF-8 bytes expected={} observed={observed}",
            length <= 512
        );
        assert_eq!(observed, length <= 512);
    }
    let ordered = scratch.join("ordered");
    fs::create_dir_all(ordered.join("nested"))?;
    fs::write(ordered.join("nested/z"), b"nested")?;
    fs::write(ordered.join("a"), b"a")?;
    let records = folder::collect_files(&ordered)?;
    assert_eq!(
        records
            .iter()
            .map(|record| record.path.as_str())
            .collect::<Vec<_>>(),
        ["a", "nested/z"]
    );
    assert_eq!(records[1].digest, h(HashContext::ExportFile, b"nested"));
    let mut inventory = test_index_without_files();
    inventory.files = List::new(records)?;
    fs::write(ordered.join(inventory.filename()), [1])?;
    for (count, expected) in [(2, false), (3, true), (4, false)] {
        let missing = ordered.join("a");
        let extra = ordered.join("extra");
        if count == 2 {
            fs::remove_file(&missing)?;
        } else if count == 3 {
            fs::write(&missing, b"a")?;
        } else {
            fs::write(extra, b"extra")?;
        }
        let observed = folder::check_inventory(&ordered, &inventory).is_ok();
        println!("inventory={count} files expected={expected} observed={observed}");
        assert_eq!(observed, expected);
    }
    for required in [1, 4097, u128::from(max) * 2 + 17] {
        let capacity = ExportCapacity {
            canonical_bytes: 0,
            distinct_chunk_bytes: 0,
            export_bytes: required,
            reusable_file_bytes: 0,
            peak_extra_bytes: required,
        };
        for supply in [required - 1, required, required + 1] {
            let expected = supply >= required;
            let observed = capacity.check_free_bytes(supply).is_ok();
            println!(
                "free={supply} bytes demand={required} expected={expected} observed={observed}"
            );
            assert_eq!(observed, expected);
        }
    }
    for marker in [index::INDEX_FILE, index::LOCAL_INDEX_FILE] {
        assert!(!index::inventory_file(marker, 1));
    }
    Ok(())
}

#[test]
fn export_preflight_rounds_each_file_and_index() {
    use std::num::NonZeroU128;

    let unit = NonZeroU128::new(4096).unwrap();
    // The tiny index consumes one more allocation unit.
    for index_len in [0_u128, 17, 4095, 4096, 4097] {
        let metadata = index_len.div_ceil(unit.get()) * unit.get();
        for (physical, accepts) in [(8191, false), (8192, true), (8193, true)] {
            let available = physical + metadata;
            let result = check_physical_space([1, 1], index_len, unit, available);
            println!("data headroom={physical}, index length={index_len}, observed {result:?}");
            if accepts {
                result.unwrap();
            } else {
                assert!(matches!(
                    result,
                    Err(Error::Store(nacre_store::Error::Capacity {
                        required,
                        available: measured,
                    })) if required == 8192 + metadata && measured == available
                ));
            }
        }
    }
    for length in [u128::MAX, u128::MAX - (unit.get() - 1)] {
        assert!(matches!(
            check_physical_space([1], length, unit, u128::MAX),
            Err(Error::Store(nacre_store::Error::Limit(
                "export allocation size"
            )))
        ));
    }
}

#[test]
fn export_recovery_removes_staged_files() -> Result<()> {
    fn identity_and_links(path: &Path) -> Result<(nacre_host::publish::EntryIdentity, u64)> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let metadata = fs::symlink_metadata(path)?;
            Ok((
                nacre_host::publish::EntryIdentity::from_metadata(&metadata),
                metadata.nlink(),
            ))
        }
        #[cfg(windows)]
        {
            use std::os::windows::io::AsHandle;
            let file = fs::File::open(path)?;
            let stamp = nacre_host::windows::files::stamp(file.as_handle())?;
            Ok((stamp.identity, u64::from(stamp.links)))
        }
    }

    let scratch = Scratch::new();
    let destination = scratch.join("published");
    let source = scratch.join("source");
    fs::create_dir(&source)?;
    let original = source.join("payload");
    let alias = source.join("alias");
    for links in 1..=3 {
        if links == 2 {
            fs::write(&original, b"original")?;
        }
        if links == 3 {
            fs::hard_link(&original, &alias)?;
        }
        let records = folder::collect_files(&source)?;
        let mut staged = PathBuf::new();
        let result = common_transaction(&destination, &mut |_| Ok(()), |stage, progress| {
            folder::write_new(stage, "independent", b"independent", progress)?;
            staged = stage.join("independent");
            if links > 1 {
                staged = stage.join("staged");
                let record = records
                    .iter()
                    .find(|record| record.path.as_str() == "payload")
                    .unwrap();
                folder::reuse_file(&source, record, stage, "staged", progress)?;
            }
            Err::<(), _>(Error::Invalid("injected interruption"))
        });
        assert!(matches!(
            result,
            Err(Error::Invalid("injected interruption"))
        ));
        let (identity, count) = identity_and_links(&staged)?;
        assert_eq!(count, links);
        recover_exports(&scratch.0)?;
        assert!(!destination.exists());
        assert_eq!(
            staged.symlink_metadata().unwrap_err().kind(),
            std::io::ErrorKind::NotFound
        );
        assert_eq!(
            fs::read_dir(scratch.join(".nacre-export-staging/folders"))?.count(),
            0
        );
        for survivor in [&original, &alias].into_iter().take((links - 1) as usize) {
            assert_eq!(fs::read(survivor)?, b"original");
            assert_eq!(identity_and_links(survivor)?, (identity, links - 1));
        }
    }
    Ok(())
}

#[test]
fn export_rechecks_remaining_capacity_on_the_locked_staging_mount() {
    struct Mounted<'a> {
        store: &'a Path,
        available_after_lock: u128,
        separate_stage_mount: bool,
    }

    impl node_capacity::Source for Mounted<'_> {
        fn disk(&self, path: &Path) -> Option<u128> {
            self.filesystem(path)?.available.bytes
        }

        fn filesystem(&self, path: &Path) -> Option<node_capacity::FilesystemCapacity> {
            let source = path.starts_with(self.store);
            let stage = path.ends_with(".nacre-export-staging/folders");
            let (volume, mount) = if source {
                ("source", "source")
            } else if stage && self.separate_stage_mount {
                ("destination", "nested")
            } else {
                ("destination", "destination")
            };
            Some(node_capacity::FilesystemCapacity {
                volume: volume.into(),
                mount: mount.into(),
                allocation_unit: std::num::NonZeroU64::new(if stage { 1024 } else { 4096 }),
                available: node_capacity::Headroom {
                    bytes: Some(if source {
                        0
                    } else if stage {
                        self.available_after_lock
                    } else {
                        u128::MAX
                    }),
                    files: Some(if source { 0 } else { u128::MAX }),
                },
                quota: None,
                pool: None,
            })
        }

        fn memory(&self) -> Option<u128> {
            Some(u128::MAX)
        }
    }

    let scratch = Scratch::new();
    let store = Store::open(scratch.join("source-store")).unwrap();
    let manifest = Manifest::genesis(nacre_model::Profile::NacreTiny).unwrap();
    let release = release(&manifest);
    store.publish(&release, &manifest, |_| Ok(())).unwrap();
    let version = store.pin(&release, |_| Ok(())).unwrap();
    let options = ExportOptions::new(Codec::F32);
    let prepared = prepare_export(release, &manifest, options).unwrap();
    let needed = prepared
        .index
        .files
        .as_slice()
        .iter()
        .map(|file| u128::from(file.length))
        .chain([prepared.index.encoded_len()])
        .map(|length| length.div_ceil(1024) * 1024)
        .sum::<u128>()
        + 1024;

    let run = |parent: &str,
               available_after_lock,
               separate_stage_mount,
               mut progress: fn(ExportStage<'_>) -> Result<()>| {
        let parent = scratch.join(parent);
        fs::create_dir(&parent).unwrap();
        let destination = parent.join("candidate");
        let result = export_admitted(
            &destination,
            &version,
            &scratch.0,
            options,
            &Mounted {
                store: store.root(),
                available_after_lock,
                separate_stage_mount,
            },
            &mut progress,
        );
        assert!(!destination.exists());
        (parent, result)
    };

    let (parent, result) = run("short", needed - 1, false, |_| {
        panic!("one byte short on the actual volume must wait before staging")
    });
    let Err(Error::Node(nacre_order::node::Failure::CapacityPending(report))) = result else {
        panic!("expected pending capacity on the actual staging volume");
    };
    assert_eq!(report.filesystems[0].required, needed);
    assert_eq!(report.filesystems[0].shortfall, Some(1));
    let folders = parent.join(".nacre-export-staging/folders");
    assert_eq!(fs::read_dir(folders).unwrap().count(), 0);

    let (_, result) = run("exact", needed, false, |stage| {
        assert!(matches!(stage, ExportStage::Staged));
        Err(Error::Invalid("fixture stopped after admission"))
    });
    assert!(matches!(
        result,
        Err(Error::Invalid("fixture stopped after admission"))
    ));

    let (parent, result) = run("nested", u128::MAX, true, |_| {
        panic!("the same device on a distinct mount cannot publish by rename")
    });
    assert!(matches!(
        result,
        Err(Error::Node(nacre_order::node::Failure::Invalid(
            "export staging filesystem"
        )))
    ));
    assert_eq!(
        fs::read_dir(parent.join(".nacre-export-staging/folders"))
            .unwrap()
            .count(),
        0
    );
}

#[test]
fn export_preflight_reports_exact_staged_bytes_and_waits_before_writing() {
    struct Disk(u128);
    impl node_capacity::Source for Disk {
        fn disk(&self, _: &Path) -> Option<u128> {
            Some(self.0)
        }
        fn memory(&self) -> Option<u128> {
            Some(u128::MAX)
        }
    }

    let scratch = Scratch::new();
    let store = Store::open(scratch.join("source-store")).unwrap();
    let manifest = Manifest::genesis(nacre_model::Profile::NacreTiny).unwrap();
    let release = release(&manifest);
    store.publish(&release, &manifest, |_| Ok(())).unwrap();
    let version = store.pin(&release, |_| Ok(())).unwrap();
    let destination = scratch.join("capacity-export");
    let options = ExportOptions::new(Codec::F32);
    let before = fs::read_dir(&scratch.0).unwrap().count();
    let Err(Error::Node(nacre_order::node::Failure::CapacityPending(report))) = export_admitted(
        &destination,
        &version,
        &scratch.0,
        options,
        &Disk(0),
        &mut |_| panic!("export must stop before staging"),
    ) else {
        panic!("export must wait for disk")
    };
    assert_eq!(fs::read_dir(&scratch.0).unwrap().count(), before);
    assert!(!scratch.join(".nacre-export-staging").exists());
    let expected = report.categories[&node_capacity::Category::Export].additional_disk;
    assert_eq!(
        report.filesystems[0].additional,
        expected + report.categories[&node_capacity::Category::Staging].additional_disk,
    );

    struct DroppingDisk;
    impl node_capacity::Source for DroppingDisk {
        fn disk(&self, path: &Path) -> Option<u128> {
            Some(if path.ends_with(".nacre-export-staging/folders") {
                0
            } else {
                u128::MAX
            })
        }
        fn memory(&self) -> Option<u128> {
            Some(u128::MAX)
        }
    }
    assert!(matches!(
        export_admitted(
            &destination,
            &version,
            &scratch.0,
            options,
            &DroppingDisk,
            &mut |_| panic!("export must stop before payload staging"),
        ),
        Err(Error::Node(nacre_order::node::Failure::CapacityPending(_)))
    ));
    assert!(!destination.exists());
    assert_eq!(
        report.filesystems[0].shortfall,
        Some(report.filesystems[0].required)
    );
    if let Some(tokenizer) = tokenizer_dir() {
        export_admitted(
            &destination,
            &version,
            &tokenizer,
            options,
            &Disk(report.filesystems[0].required),
            &mut |_| Ok(()),
        )
        .unwrap();
        let written: u128 = fs::read_dir(&destination)
            .unwrap()
            .map(|entry| u128::from(entry.unwrap().metadata().unwrap().len()))
            .sum();
        assert_eq!(written, expected);
    }
}

/// Export with host measurements and return the export result.
/// Both platforms use the same staged-volume admission path.
fn common_transaction<T>(
    destination: &Path,
    progress: &mut impl FnMut(ExportStage<'_>) -> Result<()>,
    write: impl FnOnce(&Path, &mut dyn FnMut(ExportStage<'_>) -> Result<()>) -> Result<T>,
) -> Result<T> {
    folder::transaction(
        destination,
        &node_capacity::Host,
        progress,
        |_| Ok(()),
        |(), folder, progress| write(folder, progress),
    )
}
