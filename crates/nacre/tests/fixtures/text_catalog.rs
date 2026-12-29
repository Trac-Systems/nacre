//! A wholly synthetic, test-only catalog in the Pool policy 3 form (the
//! text founding base), for offline private replay with the production
//! profile only.
//!
//! It is the generator of the stored trace catalog extended to the policy 3
//! counts: each loss kind holds exactly its policy 3 quota of families
//! (333, 222, 133, 133, 111, 0 and 68 for kinds 0..6), kind 5 is empty and
//! the Suites hold the eighteen empty buckets 7..24. Each family's symbols
//! come from BLAKE3 in derive-key mode `nacre/v1/t1-symbols` over the
//! generator input `0..32 ‖ kind ‖ index (u32 LE)`, as the trace generator
//! derives them, so a family at an index below the trace bucket size is the
//! same object in both catalogs. The generator input and the fixture marker
//! are pinned in each Source's Blobs.
//!
//! Never publish these objects, train on them, propose them or use them on
//! a live network.

#![allow(
    dead_code,
    reason = "Each test binary reads its own part of the catalog"
)]

use nacre_codec::{BoundedBytes, BoundedString, Encode, Hash, List, SortedSet, h};
use nacre_exam::{
    Blob, Body, Bucket, Document, Entry, ObjectKind, Problem, SafetyPool, Shard, Source, Suites,
    TextPool,
};

/// The fixture marker Blob every Source names as its notices.
const MARKER: &[u8] = b"Apache-2.0/T1/TEST-ONLY";
/// Symbols per short loss document and per long (kind 6) document.
const SHORT_IDS: usize = 160 + 7;
const LONG_IDS: usize = 2048 + 7;

/// One catalog object: its kind, ID and exact wire bytes.
pub(crate) struct Object {
    pub(crate) kind: ObjectKind,
    pub(crate) id: Hash,
    pub(crate) wire: Vec<u8>,
}

/// The whole synthetic policy 3 catalog.
pub(crate) struct TextCatalog {
    /// Every Blob, Source, Document, Problem, Shard and the Suites, in a
    /// fixed order, without the Pool.
    pub(crate) objects: Vec<Object>,
    pub(crate) pool: Hash,
    /// Pool 4, policy 3, generator 1, quota 8.
    pub(crate) pool_wire: Vec<u8>,
    pub(crate) suites: Hash,
    pub(crate) suites_wire: Vec<u8>,
}

impl TextCatalog {
    /// The exam catalog report that closes a founding document.
    pub(crate) fn report(&self) -> String {
        format!(
            "\n\n## Exam catalog report\n\n```json\n{{\"version\":1,\"pool\":\"{}\",\
             \"suites\":\"{}\",\"draw_rows\":{}}}\n```\n",
            hex(self.pool),
            hex(self.suites),
            nacre_codec::exam::rows(nacre_codec::exam::TEXT_POLICY)
        )
    }
}

fn hex(id: Hash) -> String {
    id.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn text(value: &str) -> BoundedString<4096> {
    BoundedString::new(value.to_owned()).unwrap()
}

struct Store(Vec<Object>);

impl Store {
    fn put(&mut self, kind: ObjectKind, object: &impl Encode) -> Hash {
        let wire = object.encode_to_vec();
        let id = h(kind.context(), &wire);
        self.0.push(Object { kind, id, wire });
        id
    }

    fn blob(&mut self, data: &[u8]) -> Hash {
        self.put(
            ObjectKind::Blob,
            &Blob {
                data: BoundedBytes::new(data.to_vec()).unwrap(),
            },
        )
    }
}

/// Build the catalog. Deterministic: the same objects on every call.
pub(crate) fn text_catalog() -> TextCatalog {
    let quotas = nacre_codec::exam::quotas(nacre_codec::exam::TEXT_POLICY);
    let mut store = Store(Vec::new());
    let marker = store.blob(MARKER);
    let mut loss = Vec::new();
    for kind in 0u8..7 {
        let mut entries = Vec::new();
        for index in 0..quotas[usize::from(kind)] {
            let mut input: Vec<u8> = (0u8..32).collect();
            input.push(kind);
            input.extend(index.to_le_bytes());
            let mut symbols = vec![0u8; if kind == 6 { LONG_IDS } else { SHORT_IDS }];
            blake3::Hasher::new_derive_key("nacre/v1/t1-symbols")
                .update(&input)
                .finalize_xof()
                .fill(&mut symbols);
            // Two common symbols and independent punctuation as distractors.
            let ids: Vec<u32> = symbols
                .iter()
                .map(|&x| u32::from(if x < 128 { x / 64 } else { 2 + x % 13 }))
                .collect();
            let original: Vec<u8> = ids.iter().map(|&id| 33 + id as u8).collect();
            let family = store.blob(&original);
            let provenance = store.blob(&input);
            let source = store.put(
                ObjectKind::Source,
                &Source {
                    corpus: BoundedString::new("T1".into()).unwrap(),
                    uri: BoundedString::new(format!("urn:t1:{}", hex(family))).unwrap(),
                    revision: BoundedString::new("1".into()).unwrap(),
                    license: BoundedString::new("Apache-2.0".into()).unwrap(),
                    license_uri: BoundedString::new(
                        "https://www.apache.org/licenses/LICENSE-2.0".into(),
                    )
                    .unwrap(),
                    notices: marker,
                    provenance,
                    original: family,
                    transform: text("t1-symbols-v1"),
                },
            );
            let sources = SortedSet::new(vec![source]).unwrap();
            let document = store.put(
                ObjectKind::Document,
                &Document {
                    sources: sources.clone(),
                    rendered: family,
                    tokens: List::new(ids).unwrap(),
                },
            );
            let problem = store.put(
                ObjectKind::Problem,
                &Problem {
                    family,
                    sources,
                    kind,
                    body: Body::Loss(document),
                },
            );
            entries.push(Entry { family, problem });
        }
        entries.sort_by_key(|entry| entry.family);
        let count = entries.len() as u32;
        let shards = if entries.is_empty() {
            Vec::new()
        } else {
            vec![store.put(
                ObjectKind::Shard,
                &Shard {
                    kind,
                    entries: List::new(entries).unwrap(),
                },
            )]
        };
        loss.push(Bucket {
            kind,
            count,
            shards: List::new(shards).unwrap(),
        });
    }
    let suites_wire = Suites::text().encode_to_vec();
    let suites = store.put(ObjectKind::Suites, &Suites::text());
    let pool_wire = TextPool(SafetyPool {
        loss: List::new(loss).unwrap(),
        suites,
    })
    .encode_to_vec();
    TextCatalog {
        objects: store.0,
        pool: h(ObjectKind::Pool.context(), &pool_wire),
        pool_wire,
        suites,
        suites_wire,
    }
}
