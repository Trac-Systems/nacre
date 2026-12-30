//! Disposable definition and independently encoded reference records.

use std::collections::BTreeMap;

use super::genesis::{Definition, Document, Expected, Pins};
use nacre_codec::{Encode, Hash, HashContext, VarU64, h};
use nacre_model::{AttentionShape, Config, FeedForward, Profile};
use nacre_scorer::nonlinear::{Coefficients, InverseRoot, ProductionInverseRoot};
use nacre_store::{CHUNK_BYTES, Geometry};

pub(crate) const SPEC: &str = "published-spec.md";
pub(crate) const REVISION: Hash = [19; 32];
pub(crate) const TIME: u64 = 1_800_000_123_456;
pub(crate) const NETWORK: u32 = 4;
pub(crate) const FILES: [&str; 16] = [
    "00-conventions.md",
    "01-model.md",
    "02-manifest.md",
    "03-scorer.md",
    "04-edits.md",
    "05-exam.md",
    "06-consensus.md",
    "07-rewards.md",
    "08-transactions.md",
    "09-crypto.md",
    "10-upgrades.md",
    "11-p2p.md",
    "12-node.md",
    "13-interfaces.md",
    "14-inference-market.md",
    "15-incentives.md",
];
// 10 §2 prepared selectors for a new network, written out independently
// of nacre_rules::FORMAT_VERSIONS.
const VERSIONS: [u16; 16] = [8, 3, 5, 6, 7, 8, 8, 8, 8, 8, 9, 8, 8, 8, 5, 8];
const RANDOMX: &[u8] =
    b"| RandomXRelease | v2.0.1 |\n| RandomXCommit | aaafe71322df6602c21a5c72937ac284724ae561 |\n";
pub(crate) const TINY_TABLE: &[u8] =
    include_bytes!("../../../nacre-rules/tests/fixtures/private-parameters.nbe");
pub(crate) const FULL_TABLE: &str =
    include_str!("../../../nacre-rules/tests/fixtures/default-parameters.hex");
/// The original-profile 160-row launch table. Historical, refused as a pin.
pub(crate) const HISTORICAL_TABLE: &str =
    include_str!("../../../nacre-rules/tests/fixtures/historical-parameters.hex");
/// The enabled 176-row launch table. No enabled genesis, refused as a pin.
pub(crate) const ACTIVE_TABLE: &str =
    include_str!("../../../nacre-rules/tests/fixtures/active-parameters.hex");
pub(crate) const POOL: &[u8] = include_bytes!("../../../nacre-rules/tests/fixtures/pool.nbe");
const SUITES: &[u8] = include_bytes!("../../../nacre-rules/tests/fixtures/suites.nbe");
pub(crate) const REWARD: &[u8] =
    include_bytes!("../../../nacre-rules/tests/fixtures/reward-table.nbe");

pub(crate) fn hex(text: &str) -> Vec<u8> {
    text.split_whitespace()
        .flat_map(|line| {
            let (pairs, extra) = line.as_bytes().as_chunks::<2>();
            assert!(extra.is_empty());
            pairs
                .iter()
                .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        })
        .collect()
}

pub(crate) fn id(text: &str) -> Hash {
    hex(text).try_into().unwrap()
}

pub(crate) fn hex_id(id: Hash) -> String {
    id.iter().map(|byte| format!("{byte:02x}")).collect()
}

pub(crate) fn files() -> [Document<'static>; 16] {
    std::array::from_fn(|i| Document {
        name: FILES[i],
        version: VERSIONS[i],
        revision: REVISION,
    })
}

pub(crate) fn definition<'a>(profile: Profile, files: &'a [Document<'static>]) -> Definition<'a> {
    Definition {
        network: NETWORK,
        time_ms: TIME,
        profile,
        spec_name: SPEC,
        spec_revision: REVISION,
        files,
        splits: Some(&[]),
    }
}

pub(crate) struct Fixture {
    pub(crate) profile: Profile,
    pub(crate) raw: BTreeMap<&'static str, Vec<u8>>,
    pub(crate) manifest: Vec<u8>,
    /// The format selector of each definition file.
    pub(crate) versions: [u16; 16],
}

/// The founding catalog's format selector for every file (10, written out).
pub(crate) const FOUNDING_VERSIONS: [u16; 16] = [10; 16];

/// The Pool 4 form of the stored Pool 2 fixture: policy 2, generator 1,
/// quota 8.
pub(crate) fn pool4() -> Vec<u8> {
    let mut raw = vec![4, 0, 0, 2, 0];
    raw.extend_from_slice(&POOL[5..]);
    raw.extend([1, 0, 8]);
    raw
}

impl Fixture {
    pub(crate) fn new(profile: Profile) -> Self {
        Self::with_catalog(profile, POOL, SUITES)
    }

    pub(crate) fn with_catalog(profile: Profile, pool_wire: &[u8], suites_wire: &[u8]) -> Self {
        Self::with_rows(profile, pool_wire, suites_wire, 1544, VERSIONS)
    }

    /// A founding definition: selector 10 on every file, the 193-row
    /// founding table, Pool 4 and its report with 1552 rows per draw.
    pub(crate) fn founding(profile: Profile) -> Self {
        let pool = pool4();
        let mut fixture = Self::with_rows(profile, &pool, SUITES, 1552, FOUNDING_VERSIONS);
        let money = nacre_rules::SafetyMoney::default();
        let table = match profile {
            Profile::Nacre => nacre_rules::ParameterTable::founding(money),
            Profile::NacreTiny => nacre_rules::ParameterTable::founding_tiny(money),
        };
        fixture
            .raw
            .insert("parameters.nbe", table.unwrap().encode_to_vec());
        fixture
    }

    /// A founding definition over a public-format catalog whose Pool 4 and
    /// Suites wires are given.
    #[allow(dead_code, reason = "The cold archive check builds its own catalog")]
    pub(crate) fn founding_with_catalog(
        profile: Profile,
        pool_wire: &[u8],
        suites_wire: &[u8],
    ) -> Self {
        let mut fixture = Self::with_rows(profile, pool_wire, suites_wire, 1552, FOUNDING_VERSIONS);
        let money = nacre_rules::SafetyMoney::default();
        let table = match profile {
            Profile::Nacre => nacre_rules::ParameterTable::founding(money),
            Profile::NacreTiny => nacre_rules::ParameterTable::founding_tiny(money),
        };
        fixture
            .raw
            .insert("parameters.nbe", table.unwrap().encode_to_vec());
        fixture
    }

    /// The founding source revision: SHA-256 over each u64 LE length and
    /// raw source, the report-bearing document first, then 00..15.
    pub(crate) fn source_revision(&self) -> Hash {
        use sha2::Digest;
        let mut sha = sha2::Sha256::new();
        for name in std::iter::once(SPEC).chain(FILES) {
            let raw = &self.raw[name];
            sha.update((raw.len() as u64).to_le_bytes());
            sha.update(raw);
        }
        sha.finalize().into()
    }

    fn with_rows(
        profile: Profile,
        pool_wire: &[u8],
        suites_wire: &[u8],
        draw_rows: usize,
        versions: [u16; 16],
    ) -> Self {
        let pool = hex_id(h(HashContext::ExamPool, pool_wire));
        let suites = hex_id(h(HashContext::ExamSuites, suites_wire));
        let spec = format!(
            "# Disposable private definition\n\n## Exam catalog report\n\n```json\n{{\"version\":1,\"pool\":\"{pool}\",\"suites\":\"{suites}\",\"draw_rows\":{draw_rows}}}\n```\n"
        );
        let tokenizer = hex(concat!(
            "010000627e34010000000019e773648cb4e65de8660ea6365e10acca112d42a854923df93db4a6f333a82df9",
            "0200000000000098b1271574f41abf89427ae2dda030d94dc9478f0edc5a8bd240db213c6fd5fc",
            "c62a0000000000000c4099f3382d6c92700dfb99725025360966fd73032f0ecf32377c0d9e6309c5"
        ));
        let (table, inverse_root, scorer_version) = match profile {
            Profile::Nacre => (
                hex(FULL_TABLE),
                ProductionInverseRoot.encode_to_vec(),
                [2, 0, 2, 0],
            ),
            Profile::NacreTiny => (
                TINY_TABLE.to_vec(),
                InverseRoot.encode_to_vec(),
                [1, 0, 1, 0],
            ),
        };
        let coefficients = Coefficients.encode_to_vec();
        let scorer = [
            &[1, 0][..],
            &h(HashContext::Coefficients, &coefficients),
            &h(HashContext::InverseRoot, &inverse_root),
            &scorer_version,
        ]
        .concat();
        let mut raw = BTreeMap::from([
            (SPEC, spec.into_bytes()),
            ("parameters.nbe", table),
            ("tokenizer.nbe", tokenizer),
            ("scorer.nbe", scorer),
            ("coefficients.nbe", coefficients),
            ("inverse-root.nbe", inverse_root),
            ("reward-table.nbe", REWARD.to_vec()),
            ("pool.nbe", pool_wire.to_vec()),
            ("suites.nbe", suites_wire.to_vec()),
        ]);
        for (i, name) in FILES.into_iter().enumerate() {
            raw.insert(name, format!("Disposable definition {i}\n").into_bytes());
        }
        raw.get_mut(FILES[6]).unwrap().extend_from_slice(RANDOMX);
        let manifest = reference_manifest(profile);
        Self {
            profile,
            raw,
            manifest,
            versions,
        }
    }

    pub(crate) fn reference(&self, network: u32, time: u64) -> Reference {
        let raw_id = |context, name| h(context, &self.raw[name]);
        let spec = raw_id(HashContext::UpgradeSpec, SPEC);
        let mut formats = vec![1, 0, 16];
        for (i, name) in FILES.into_iter().enumerate() {
            formats.push(i as u8);
            formats.extend(self.versions[i].to_le_bytes());
            formats.extend(raw_id(HashContext::FormatDefinition, name));
        }
        formats.extend([0, 0]);

        let model = h(HashContext::Manifest, &self.manifest);
        let table = raw_id(HashContext::Parameters, "parameters.nbe");
        let reward = raw_id(HashContext::RewardTable, "reward-table.nbe");
        let pool = raw_id(HashContext::ExamPool, "pool.nbe");
        let guards = raw_id(HashContext::ExamSuites, "suites.nbe");
        let tokenizer = raw_id(HashContext::Tokenizer, "tokenizer.nbe");
        let mut rules = vec![1, 0];
        for hash in [
            [0; 32],
            spec,
            h(HashContext::Formats, &formats),
            table,
            tokenizer,
            raw_id(HashContext::Scorer, "scorer.nbe"),
            pool,
            guards,
            reward,
        ] {
            rules.extend(hash);
        }
        rules.push(0);
        let rules_id = h(HashContext::Rules, &rules);
        let upgrade = [&[1, 0][..], &rules_id, &[0]].concat();
        let minimum = match self.profile {
            Profile::Nacre => 549_913_472u128,
            Profile::NacreTiny => 5_020_566,
        };
        let mut state = vec![2, 0];
        state.extend([0; 32]);
        state.extend(minimum.to_le_bytes());
        state.extend([0; 16 + 16 + 1]);
        state.extend(1u128.to_le_bytes());
        state.extend(h(HashContext::UpgradeState, &upgrade));
        let mut genesis = vec![1, 0];
        genesis.extend(network.to_le_bytes());
        genesis.extend([0; 4]);
        genesis.extend(time.to_le_bytes());
        for hash in [
            model,
            h(HashContext::State, &state),
            rules_id,
            table,
            reward,
            pool,
            guards,
            tokenizer,
        ] {
            genesis.extend(hash);
        }
        Reference {
            spec,
            formats,
            model: self.manifest.clone(),
            state,
            upgrade,
            rules,
            genesis,
        }
    }
}

pub(crate) struct Reference {
    spec: Hash,
    pub(crate) formats: Vec<u8>,
    pub(crate) model: Vec<u8>,
    pub(crate) state: Vec<u8>,
    pub(crate) upgrade: Vec<u8>,
    pub(crate) rules: Vec<u8>,
    pub(crate) genesis: Vec<u8>,
}

impl Reference {
    pub(crate) fn pins(&self, profile: Profile) -> Pins<'_> {
        fn pin(context: HashContext, bytes: &[u8]) -> Expected<'_> {
            Expected {
                bytes,
                id: h(context, bytes),
            }
        }
        Pins {
            revision: REVISION,
            spec_name: SPEC,
            spec_hash: self.spec,
            network: NETWORK,
            time_ms: TIME,
            profile,
            splits: &[],
            calibration: None,
            formats: pin(HashContext::Formats, &self.formats),
            manifest: pin(HashContext::Manifest, &self.model),
            state: pin(HashContext::State, &self.state),
            upgrade: pin(HashContext::UpgradeState, &self.upgrade),
            rules: pin(HashContext::Rules, &self.rules),
            genesis: pin(HashContext::Genesis, &self.genesis),
        }
    }
}

// Encode the reference from config/geometry and a reusable positive-zero
// byte buffer. Compare its ID to the published model vectors as well.
fn reference_manifest(profile: Profile) -> Vec<u8> {
    let (config, format, profile_tag, expected) = match profile {
        Profile::Nacre => (
            Config::nacre(),
            2u16,
            0u8,
            "046941bc39e76d61c1ea2879d6c0afa04a71a82d04b19db05e50c30b384aede0",
        ),
        Profile::NacreTiny => (
            Config::nacre_tiny(),
            1u16,
            1u8,
            "9e757cede46685c8a001911521088b92a4fddf5a99317fe211e17372ff5fa17f",
        ),
    };
    let mut wire = format.to_le_bytes().to_vec();
    wire.extend([profile_tag, 0]);
    if format == 2 {
        wire.extend((config.h as u32).to_le_bytes());
    }
    VarU64(config.layers.len() as u64).encode(&mut wire);
    for layer in config.layers.iter().chain([&config.mtp]) {
        assert!(!layer.bypass);
        let (width, slots) = match &layer.feed_forward {
            FeedForward::Dense { width } => (*width, &[][..]),
            FeedForward::Moe { width, slots } => (*width, slots.as_slice()),
        };
        wire.push(0);
        wire.extend((width as u32).to_le_bytes());
        VarU64(slots.len() as u64).encode(&mut wire);
        for slot in slots {
            wire.extend(slot.id.to_le_bytes());
            wire.push(u8::from(slot.enabled));
        }
        if format == 2 {
            wire.extend((layer.h as u32).to_le_bytes());
            let dims: &[usize] = match layer.shape {
                AttentionShape::Linear { b, c } => &[b, c],
                AttentionShape::Sparse {
                    a,
                    u,
                    w,
                    q,
                    k,
                    j,
                    i,
                } => &[a, u, w, q, k, j, i],
            };
            for &dim in dims {
                wire.extend((dim as u32).to_le_bytes());
            }
        }
    }
    let table = config.tensor_table().unwrap();
    let zero = vec![0; CHUNK_BYTES];
    let mut digests = BTreeMap::new();
    VarU64(table.len() as u64).encode(&mut wire);
    for tensor in table {
        let geometry =
            Geometry::for_manifest(format, profile, &tensor.name, &tensor.shape).unwrap();
        VarU64(tensor.name.len() as u64).encode(&mut wire);
        wire.extend(tensor.name.as_bytes());
        VarU64(tensor.shape.len() as u64).encode(&mut wire);
        for dim in tensor.shape {
            wire.extend((dim as u32).to_le_bytes());
        }
        VarU64(geometry.chunk_count() as u64).encode(&mut wire);
        for index in 0..geometry.chunk_count() {
            let bytes = 4 * geometry.chunk_elements(index).unwrap();
            let digest = digests
                .entry(bytes)
                .or_insert_with(|| h(HashContext::Chunk, &zero[..bytes]));
            wire.extend_from_slice(digest);
        }
    }
    assert_eq!(h(HashContext::Manifest, &wire), id(expected));
    wire
}
