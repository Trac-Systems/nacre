#[path = "pilot_search/scratch.rs"]
mod scratch;
use scratch::Scratch;

#[allow(dead_code, reason = "This target uses the human-origin fixture")]
#[path = "../src/catalog.rs"]
mod catalog;

use std::{
    collections::BTreeMap,
    fs, io,
    path::{Path, PathBuf},
    process::Command,
};

use catalog::{
    ImportInput, Importer, Origin,
    forms::{
        CHAT, EXTRACT, FormBudget, FormInput, FormReview, Part, ReviewedGenerator, ReviewedOrigin,
        ReviewedSource, Rights, blob_wire_len, check_ids, checked_sum, checked_wire_len,
        document_wire_len, source_wire_len,
    },
};
use nacre_codec::{Decode, Hash, Reader, VarU64};
use nacre_exam::{Blob, Document, Error, ObjectKey, ObjectKind, Source};
use nacre_text::{ARTIFACTS, GMASK, Tokenizer, parse_json};

type Objects = BTreeMap<ObjectKey, Vec<u8>>;

// Spec 00, 01 and 05 limits used by the independent fixtures.
const MAX_BYTES: usize = 16_777_216;
const MAX_TOKENS: usize = 1_048_576;
const VOCAB_SIZE: u32 = 154_880;
const MAX_MESSAGES: usize = 4096;
const MAX_FANOUT: usize = 4096;
const MAX_TOOLS: usize = 128;
const MAX_CALLS: usize = 128;
const MAX_ARGUMENTS: usize = 128;
const MAX_DEPTH: usize = 16;

const MARKER: &str = "[gMASK]";
const ACCENT: &str = "Cafe\u{301}\r\n";
const ACCENT_IDS: &[u32] = &[34, 5645, 53481, 319];

fn budget() -> FormBudget {
    FormBudget {
        rows: usize::MAX,
        visits: usize::MAX,
        copied: usize::MAX,
        tokenization: usize::MAX,
        retained: usize::MAX,
        output: usize::MAX,
    }
}

impl Scratch {
    fn object_path(&self, key: ObjectKey) -> PathBuf {
        let hex: String = key.id.iter().map(|byte| format!("{byte:02x}")).collect();
        self.0.join(format!("{}-{hex}", key.kind as u8))
    }

    fn object(&self, kind: ObjectKind, id: Hash) -> Vec<u8> {
        let key = ObjectKey::new(kind, id);
        let wire = fs::read(self.object_path(key)).unwrap();
        assert_eq!(ObjectKey::from_wire(kind, &wire), key);
        wire
    }

    fn blob(&self, id: Hash) -> Vec<u8> {
        Blob::decode_exact(&self.object(ObjectKind::Blob, id))
            .unwrap()
            .data
            .into_inner()
    }
}

fn source<'a>(uri: &'a str, original: &'a str) -> ReviewedSource<'a> {
    ReviewedSource {
        corpus: "inert test examples",
        uri,
        revision: "fixed-example-r1",
        license: "CC-BY-4.0",
        license_version: "4.0",
        license_uri: "https://example.invalid/license",
        attribution: "Synthetic fixture only",
        notices: b"Inert specimen of actual notice bytes\r\n",
        original: original.as_bytes(),
        changes: "Select byte spans and preserve exact joins.",
        provenance: "Inert fixture lineage",
        clearance: "Inert fixture clearance",
        database_material: false,
        rights: Some(Rights::ContentOnly {
            content: "Fixture content grant",
        }),
        origin: Some(ReviewedOrigin::Human),
    }
}

fn whole(source: usize, original: &str) -> Part<'_> {
    Part {
        source,
        start: 0,
        end: original.len(),
        join: "",
    }
}

// This writer deliberately does not use any NBE writers or production form
// serialization. It independently produces the reviewed commitment.
fn count(out: &mut Vec<u8>, mut number: usize) {
    loop {
        let low = (number % 128) as u8;
        number /= 128;
        out.push(low + 128 * u8::from(number != 0));
        if number == 0 {
            break;
        }
    }
}

fn frame(out: &mut Vec<u8>, bytes: &[u8]) {
    count(out, bytes.len());
    out.extend_from_slice(bytes);
}

fn put(objects: &mut Objects, kind: ObjectKind, wire: Vec<u8>) -> ObjectKey {
    let key = independent_key(kind, &wire);
    objects.insert(key, wire);
    key
}

fn independent_key(kind: ObjectKind, wire: &[u8]) -> ObjectKey {
    let context = match kind {
        ObjectKind::Blob => "nacre/v1/exam-blob",
        ObjectKind::Source => "nacre/v1/exam-source",
        ObjectKind::Document => "nacre/v1/exam-document",
        _ => unreachable!("fixture record kind"),
    };
    ObjectKey::new(kind, blake3::derive_key(context, wire))
}

fn put_blob(objects: &mut Objects, data: &[u8]) -> Hash {
    let mut wire = vec![1, 0];
    frame(&mut wire, data);
    put(objects, ObjectKind::Blob, wire).id
}

fn source_wire(source: ReviewedSource<'_>, transform: &str, links: [Hash; 3]) -> Vec<u8> {
    let mut wire = vec![1, 0];
    for field in [
        source.corpus,
        source.uri,
        source.revision,
        source.license,
        source.license_uri,
    ] {
        frame(&mut wire, field.as_bytes());
    }
    for link in links {
        wire.extend(link);
    }
    frame(&mut wire, transform.as_bytes());
    wire
}

fn document_wire(sources: &[Hash], rendered: Hash, ids: &[u32]) -> Vec<u8> {
    let mut wire = vec![1, 0];
    count(&mut wire, sources.len());
    for id in sources {
        wire.extend(id);
    }
    wire.extend(rendered);
    count(&mut wire, ids.len());
    for id in ids {
        wire.extend(id.to_le_bytes());
    }
    wire
}

fn expected_archive(input: FormInput<'_>, rendered: &[u8], ids: &[u32]) -> (ObjectKey, Objects) {
    let mut objects = BTreeMap::new();
    let mut keys = Vec::new();
    for (ordinal, source) in input.sources.iter().copied().enumerate() {
        let mut evidence = vec![2, 0, input.kind];
        count(&mut evidence, ordinal);
        match source.origin.unwrap() {
            ReviewedOrigin::Human => evidence.push(0),
            ReviewedOrigin::EligibleOpen => evidence.push(1),
            ReviewedOrigin::Generated {
                model,
                inputs,
                request,
            } => {
                evidence.push(2);
                frame(&mut evidence, model.as_bytes());
                count(&mut evidence, inputs.len());
                for input in inputs {
                    evidence.extend(input);
                }
                evidence.extend(request);
            }
            _ => panic!("fixture origin"),
        }
        let (content, database) = match source.rights.unwrap() {
            Rights::ContentOnly { content } => (content, None),
            Rights::DatabaseAndContent { content, database } => (content, Some(database)),
        };
        for field in [
            source.license_version,
            source.attribution,
            source.changes,
            source.provenance,
            source.clearance,
            content,
        ] {
            frame(&mut evidence, field.as_bytes());
        }
        evidence.push(u8::from(database.is_some()));
        if let Some(database) = database {
            frame(&mut evidence, database.as_bytes());
        }
        count(
            &mut evidence,
            input
                .parts
                .iter()
                .filter(|part| part.source == ordinal)
                .count(),
        );
        for (index, part) in input
            .parts
            .iter()
            .enumerate()
            .filter(|(_, part)| part.source == ordinal)
        {
            count(&mut evidence, index);
            count(&mut evidence, part.start);
            count(&mut evidence, part.end);
            frame(&mut evidence, part.join.as_bytes());
        }
        let evidence = put_blob(&mut objects, &evidence);
        let notices = put_blob(&mut objects, source.notices);
        let original = put_blob(&mut objects, source.original);
        let wire = source_wire(source, input.transform, [notices, evidence, original]);
        keys.push(put(&mut objects, ObjectKind::Source, wire).id);
    }
    keys.sort_unstable();
    let rendered = put_blob(&mut objects, rendered);
    let key = put(
        &mut objects,
        ObjectKind::Document,
        document_wire(&keys, rendered, ids),
    );
    (key, objects)
}

fn read_count(reader: &mut Reader<'_>) -> usize {
    VarU64::decode(reader).unwrap().0.try_into().unwrap()
}

fn read_field<'a>(reader: &mut Reader<'a>) -> &'a [u8] {
    let length = read_count(reader);
    reader.take(length).unwrap()
}

fn cold_replay(
    directory: &Path,
    document_key: ObjectKey,
    objects: &Objects,
    input: FormInput<'_>,
    rendered: &[u8],
    ids: &[u32],
) -> Vec<Hash> {
    let disk = Scratch::new();
    for (&key, wire) in objects {
        fs::write(disk.object_path(key), wire).unwrap();
    }
    let doc = Document::decode_exact(&disk.object(ObjectKind::Document, document_key.id)).unwrap();
    assert_eq!(doc.tokens.as_slice(), ids);
    assert_eq!(disk.blob(doc.rendered), rendered);
    let mut excerpts = BTreeMap::new();
    let mut order = BTreeMap::new();
    for id in doc.sources.as_slice() {
        let record = Source::decode_exact(&disk.object(ObjectKind::Source, *id)).unwrap();
        let data = disk.blob(record.provenance);
        let mut evidence = Reader::new(&data);
        assert_eq!(u16::decode(&mut evidence).unwrap(), 2);
        assert_eq!(u8::decode(&mut evidence).unwrap(), input.kind);
        let ordinal = read_count(&mut evidence);
        assert!(order.insert(ordinal, *id).is_none());
        let reviewed = input.sources[ordinal];
        assert_eq!(record.transform.as_str(), input.transform);
        assert_eq!(
            [
                record.corpus.as_str(),
                record.uri.as_str(),
                record.revision.as_str(),
                record.license.as_str(),
                record.license_uri.as_str()
            ],
            [
                reviewed.corpus,
                reviewed.uri,
                reviewed.revision,
                reviewed.license,
                reviewed.license_uri
            ],
        );
        let origin = u8::decode(&mut evidence).unwrap();
        match reviewed.origin.unwrap() {
            ReviewedOrigin::Human => assert_eq!(origin, 0),
            ReviewedOrigin::EligibleOpen => assert_eq!(origin, 1),
            ReviewedOrigin::Generated {
                model,
                inputs,
                request,
            } => {
                assert_eq!(origin, 2);
                assert_eq!(read_field(&mut evidence), model.as_bytes());
                assert_eq!(read_count(&mut evidence), inputs.len());
                for input in inputs {
                    assert_eq!(Hash::decode(&mut evidence).unwrap(), *input);
                }
                assert_eq!(Hash::decode(&mut evidence).unwrap(), request);
            }
            _ => panic!("unexpected origin in archive"),
        }
        let (content, database) = match reviewed.rights.unwrap() {
            Rights::ContentOnly { content } => (content, None),
            Rights::DatabaseAndContent { content, database } => (content, Some(database)),
        };
        for field in [
            reviewed.license_version,
            reviewed.attribution,
            reviewed.changes,
            reviewed.provenance,
            reviewed.clearance,
            content,
        ] {
            assert_eq!(read_field(&mut evidence), field.as_bytes());
        }
        assert_eq!(bool::decode(&mut evidence).unwrap(), database.is_some());
        if let Some(database) = database {
            assert_eq!(read_field(&mut evidence), database.as_bytes());
        }
        let original = disk.blob(record.original);
        assert_eq!(original, reviewed.original);
        assert_eq!(disk.blob(record.notices), reviewed.notices);
        for _ in 0..read_count(&mut evidence) {
            let index = read_count(&mut evidence);
            let start = read_count(&mut evidence);
            let end = read_count(&mut evidence);
            let join = read_field(&mut evidence);
            let mut segment = join.to_vec();
            segment.extend_from_slice(&original[start..end]);
            assert!(excerpts.insert(index, segment).is_none());
        }
        assert_eq!(evidence.remaining(), 0);
    }
    assert!(order.keys().copied().eq(0..input.sources.len()));
    assert!(excerpts.keys().copied().eq(0..input.parts.len()));
    let extracted: Vec<u8> = excerpts.into_values().flatten().collect();
    let tokenizer = Tokenizer::load(directory).unwrap();
    let replayed = match input.transform {
        CHAT => tokenizer.render_chat_json(&extracted).unwrap().into_bytes(),
        EXTRACT => extracted,
        _ => panic!("fixture transform"),
    };
    assert_eq!(replayed, rendered);
    assert_eq!(tokenizer.encode_bytes(&replayed).unwrap(), ids);
    order.into_values().collect()
}

struct ColdWire<'a>(&'a [u8]);
impl<'a> ColdWire<'a> {
    fn take(&mut self, n: usize) -> &'a [u8] {
        let (x, rest) = self.0.split_at(n);
        self.0 = rest;
        x
    }
    fn hash(&mut self) -> Hash {
        self.take(32).try_into().unwrap()
    }
    fn count(&mut self) -> usize {
        let mut v = 0;
        for i in 0..10 {
            let b = self.take(1)[0];
            if i == 9 {
                assert_eq!(b, 1)
            }
            v |= usize::from(b & 127) << (7 * i);
            if b < 128 {
                assert!(i == 0 || b != 0);
                return v;
            }
        }
        panic!()
    }
    fn field(&mut self) -> &'a [u8] {
        let len = self.count();
        self.take(len)
    }
    fn done(self) {
        assert!(self.0.is_empty())
    }
}
fn read_cold_wire(disk: &Scratch, k: ObjectKind, id: Hash) -> Vec<u8> {
    let key = ObjectKey { kind: k, id };
    let wire = fs::read(disk.object_path(key)).unwrap();
    assert_eq!(independent_key(k, &wire), key);
    assert_eq!(&wire[..2], [1, 0]);
    wire
}
fn read_cold_blob(d: &Scratch, h: Hash) -> Vec<u8> {
    let b = read_cold_wire(d, ObjectKind::Blob, h);
    let mut r = ColdWire(&b[2..]);
    let v = r.field().to_vec();
    r.done();
    v
}
fn replay_cold_extraction(d: &Scratch, id: Hash) -> (Vec<u8>, Vec<u32>) {
    let wire = read_cold_wire(d, ObjectKind::Document, id);
    let mut doc = ColdWire(&wire[2..]);
    let n = doc.count();
    let mut prev = None;
    let mut sources = BTreeMap::new();
    let mut segments = BTreeMap::new();
    for _ in 0..n {
        let key = doc.hash();
        assert!(prev.is_none_or(|p| p < key));
        prev = Some(key);
        let wire = read_cold_wire(d, ObjectKind::Source, key);
        let mut s = ColdWire(&wire[2..]);
        for _ in 0..5 {
            assert!(!s.field().is_empty())
        }
        assert!(!read_cold_blob(d, s.hash()).is_empty());
        let data = read_cold_blob(d, s.hash());
        let original = read_cold_blob(d, s.hash());
        assert_eq!(s.field(), b"ordered-extraction-v1");
        s.done();
        let mut p = ColdWire(&data);
        assert_eq!(p.take(3), [2, 0, 3]);
        let ord = p.count();
        assert!(sources.insert(ord, key).is_none());
        match p.take(1)[0] {
            0 | 1 => (),
            2 => {
                assert_eq!(p.field(), b"fixture-open");
                assert_eq!(p.count(), 2);
                assert_eq!([p.hash(), p.hash(), p.hash()], [[4; 32], [5; 32], [6; 32]]);
            }
            _ => panic!(),
        }
        for _ in 0..6 {
            assert!(!p.field().is_empty())
        }
        match p.take(1)[0] {
            0 => (),
            1 => assert_eq!(p.field(), b"db"),
            _ => panic!(),
        }
        let mut last = None;
        let parts = p.count();
        assert!(parts > 0);
        for _ in 0..parts {
            let i = p.count();
            assert!(last.is_none_or(|v| v < i));
            last = Some(i);
            let start = p.count();
            let end = p.count();
            let x = [p.field(), &original[start..end]].concat();
            assert!(segments.insert(i, x).is_none());
        }
        p.done();
    }
    assert!(sources.keys().copied().eq(0..n));
    assert!(segments.keys().copied().eq(0..segments.len()));
    assert!(!sources.values().is_sorted());
    let bytes: Vec<_> = segments.into_values().flatten().collect();
    assert_eq!(read_cold_blob(d, doc.hash()), bytes);
    let ids = (0..doc.count())
        .map(|_| u32::from_le_bytes(doc.take(4).try_into().unwrap()))
        .collect();
    doc.done();
    for op in 0..4 {
        let mut bad = wire.clone();
        match op {
            0 => {
                bad.splice(2..4, [130, 129, 0]);
            }
            1 => bad.copy_within(4..36, 36),
            2 => bad[4..68].rotate_left(32),
            _ => bad.push(0),
        }
        assert!(Document::decode_exact(&bad).is_err());
    }
    (bytes, ids)
}
fn write_cold_extraction(importer: &Importer, disk: &Scratch) -> Hash {
    let names: Vec<_> = (0..130).map(|i| format!("urn:rp7:{i}")).collect();
    let pad = MARKER.repeat(33);
    let mut src: Vec<_> = names.iter().map(|x| source(x, MARKER)).collect();
    src[0].original = b"noiseCa[gMASK]";
    src[1].original = "fe\u{301}\r\nx".as_bytes();
    src[1].origin = Some(ReviewedOrigin::Generated {
        model: "fixture-open",
        inputs: &[[4; 32], [5; 32]],
        request: [6; 32],
    });
    src[1].database_material = true;
    src[1].rights = Some(Rights::DatabaseAndContent {
        content: "content",
        database: "db",
    });
    src[2].original = pad.as_bytes();
    let mut parts = vec![
        Part {
            source: 0,
            start: 5,
            end: 7,
            join: "",
        },
        Part {
            source: 1,
            start: 0,
            end: 6,
            join: "",
        },
        Part {
            source: 0,
            start: 7,
            end: 14,
            join: MARKER,
        },
    ];
    for (i, source) in src.iter().enumerate().skip(2) {
        parts.push(Part {
            source: i,
            start: 0,
            end: source.original.len(),
            join: "",
        });
    }
    let f = FormInput {
        kind: 3,
        transform: "ordered-extraction-v1",
        sources: &src,
        parts: &parts,
    };
    let text = ACCENT.to_owned() + &MARKER.repeat(162);
    let ids = [ACCENT_IDS, &[154822; 162]].concat();
    let (document, objects) = expected_archive(f, text.as_bytes(), &ids);
    let rev = FormReview {
        document,
        rendered: text.as_bytes(),
        ids: &ids,
        approved_generators: &[ReviewedGenerator {
            model: "fixture-open",
            open_weight_evidence: "Fixture open weights",
        }],
    };
    let got = importer.import_form(f, rev, &mut budget()).unwrap();
    assert_objects(got.objects(), &objects);
    for (key, wire) in got.objects() {
        fs::write(disk.object_path(*key), wire).unwrap();
    }
    for swapped in [false, true] {
        let mut s = src.clone();
        let mut p = parts.clone();
        if swapped {
            s.swap(3, 4);
            p.swap(4, 5);
            p[4].source = 3;
            p[5].source = 4
        } else {
            s[1].original = "fe\u{301}\r\ny".as_bytes()
        }
        let new = FormInput {
            sources: &s,
            parts: &p,
            ..f
        };
        let (key, _) = expected_archive(new, text.as_bytes(), &ids);
        assert_ne!(key, document);
        assert_eq!(
            importer
                .import_form(
                    new,
                    FormReview {
                        document: key,
                        ..rev
                    },
                    &mut budget()
                )
                .unwrap()
                .document(),
            key
        );
        assert!(matches!(
            importer.import_form(new, rev, &mut budget()),
            Err(Error::WrongCopy(_))
        ));
    }
    document.id
}
fn cold_extraction(importer: &Importer) {
    let disk = Scratch::new();
    let key = write_cold_extraction(importer, &disk);
    assert_eq!(
        blake3::Hash::from(key).to_hex().as_str(),
        "5ff8227f78014587c1908ba5e4997e05ab16628281034899c5427c12d33df96b",
    );
    let (rendered, ids) = replay_cold_extraction(&disk, key);
    assert_eq!(
        rendered,
        (ACCENT.to_owned() + &MARKER.repeat(162)).as_bytes()
    );
    assert_eq!(ids, [ACCENT_IDS, &[154822; 162]].concat());
}

fn assert_objects(actual: &[(ObjectKey, Vec<u8>)], expected: &Objects) {
    assert!(actual.iter().map(|(key, wire)| (key, wire)).eq(expected));
}

fn verify(
    importer: &Importer,
    input: FormInput<'_>,
    rendered: &str,
    ids: &[u32],
    approved: &[ReviewedGenerator<'_>],
) -> (ObjectKey, Objects) {
    let (document, expected) = expected_archive(input, rendered.as_bytes(), ids);
    let review = FormReview {
        document,
        rendered: rendered.as_bytes(),
        ids,
        approved_generators: approved,
    };
    let imported = importer.import_form(input, review, &mut budget()).unwrap();
    assert_eq!(imported.document(), document);
    assert_objects(imported.objects(), &expected);
    (document, expected)
}

fn verbatim(importer: &Importer) {
    let mut objects = BTreeMap::new();
    let text = source("https://example.invalid/b5", ACCENT);
    let original = put_blob(&mut objects, text.original);
    let notices = put_blob(&mut objects, text.notices);
    let mut evidence = vec![1, 0, 0];
    frame(&mut evidence, text.provenance.as_bytes());
    frame(&mut evidence, text.clearance.as_bytes());
    let provenance = put_blob(&mut objects, &evidence);
    let wire = source_wire(text, "verbatim-v1", [notices, provenance, original]);
    let key = put(&mut objects, ObjectKind::Source, wire);
    let document = put(
        &mut objects,
        ObjectKind::Document,
        document_wire(&[key.id], original, ACCENT_IDS),
    );
    let imported = importer
        .import(ImportInput {
            corpus: text.corpus,
            uri: text.uri,
            revision: text.revision,
            license: text.license,
            license_uri: text.license_uri,
            notices: text.notices,
            origin: Some(Origin::Human),
            origin_evidence: text.provenance.as_bytes(),
            human_clearance: text.clearance.as_bytes(),
            original: text.original,
            transform: "verbatim-v1",
            expected_rendered: text.original,
            expected_ids: ACCENT_IDS,
            expected_document: document,
        })
        .unwrap();
    assert_eq!(imported.objects(), &objects);
}

// The full ID digest covers each little-endian u32, including every padding
// marker. Keys and digests were checked with the pinned encoder and wire writer.
fn frozen_vector(kind: u8, key: ObjectKey, ids: &[u32]) {
    const EXPECTED: [(usize, &str, &str); 7] = [
        (
            164,
            "47e0c76db29c36c0aa03a33aa235c0c9388c9901429ea0daa8178afa874546a1",
            "6ece089ba9e09ef915f6402eb0c9c468fb5e3938a82bebc7db080d4ea5232279",
        ),
        (
            167,
            "4e4fa4fe5cfcea5eb328cc8518dde7066ea616b19aab6af438ba1bd5d75f6592",
            "825508a2fccff695669e7e174d93ec03e80fb3fcc4cbfeb31cbf03fad0006e4b",
        ),
        (
            168,
            "cfa6749c0002c0409057ac1aca17e396666761d66d4b152dd74296018c7ad46c",
            "03f08d92c955c9b72d4acdcea6c562448db41f71023348ce86cf4f8374bff763",
        ),
        (
            166,
            "52b9d183a4f2f9c243c0d2d3248a1d9cbda48cbb2a52d5907feee909312a1a27",
            "cc9ec36da92692933ab38edeb0af203b3e151c9facb1b4ee88587d403aea0b07",
        ),
        (
            346,
            "f119d95da7576e60ace7e7215b93658cf8e21d23d0c5cfff935a752fee4a1893",
            "42a647731affd4d12b905fbd9d3f741684e8e7dc8e9afc927a55e4f6886dd0d8",
        ),
        (
            478,
            "f4603839858cdeef589aebcf5f6c1273f579a40ff04110104415f1ffee89a804",
            "15d09d2d3912e6a9cbe195522936434048245d6e491d8ca5c7f758c03eeb2660",
        ),
        (
            2054,
            "73fb54ac2fc495240d4b4f2dccef9fcabe791dad8810a8f886040c48dd004ec7",
            "c92e3f09d68abb5ad9272bc20e8507be3fe904c05bcd4fc00c6cc506c2256e12",
        ),
    ];
    let (count, digest, document) = EXPECTED[usize::from(kind)];
    let bytes: Vec<_> = ids.iter().flat_map(|id| id.to_le_bytes()).collect();
    assert_eq!(ids.len(), count);
    assert_eq!(blake3::hash(&bytes).to_hex().as_str(), digest);
    assert_eq!(key.kind, ObjectKind::Document);
    assert_eq!(blake3::Hash::from(key.id).to_hex().as_str(), document);
}

fn loss_kinds(importer: &Importer, tokenizer: &Tokenizer) {
    let no_generators = [];
    for (kind, prefix) in [
        (0, "One inert example.\r\n"),
        (1, "let pebble = 2;\n"),
        (2, "2 + 3 = 5\n"),
        (3, "café と 雪\n"),
        (6, "First page\r\nSecond page\n"),
    ] {
        let minimum = if kind == 6 { 2048 } else { 160 };
        let text = format!("{prefix}{}", MARKER.repeat(minimum));
        let sources = [source("https://example.invalid/single", &text)];
        let parts = [whole(0, &text)];
        let input = FormInput {
            kind,
            transform: EXTRACT,
            sources: &sources,
            parts: &parts,
        };
        let mut ids = tokenizer.encode(prefix).unwrap();
        ids.extend(std::iter::repeat_n(GMASK, minimum));
        assert_eq!(tokenizer.encode(&text).unwrap(), ids);
        let (key, _) = verify(importer, input, &text, &ids, &no_generators);
        frozen_vector(kind, key, &ids);
    }
}

fn dialogue(directory: &Path, importer: &Importer, tokenizer: &Tokenizer) {
    let padding = " pebble".repeat(165);
    let user = format!(r#"{{"role":"user","content":"Arrange inert objects.{padding}"}}"#);
    let raw = format!(r#"{{"messages":[{user}],"add_generation_prompt":true}}"#);
    let rendered = format!(
        "[gMASK]<sop><|system|>Reasoning Effort: Max<|user|>Arrange inert objects.{padding}<|assistant|><think>"
    );
    let ids = tokenizer.encode(&rendered).unwrap();
    assert!(ids.ends_with(&nacre_text::GENERATION_SUFFIX));
    let sources = [source("https://example.invalid/instructions", &raw)];
    let parts = [whole(0, &raw)];
    let input = FormInput {
        kind: 4,
        transform: CHAT,
        sources: &sources,
        parts: &parts,
    };
    let (key, archive) = verify(importer, input, &rendered, &ids, &[]);
    frozen_vector(input.kind, key, &ids);
    cold_replay(directory, key, &archive, input, rendered.as_bytes(), &ids);

    let opening = format!(
        r#"{{"add_generation_prompt":false,"tools":[{{"function":{{"name":"Inspect","parameters":{{"type":"object"}}}},"type":"function"}}],"messages":[{user}"#
    );
    let history = concat!(
        r#"{"role":"assistant","tool_calls":[{"id":"fixture","function":{"name":"Inspect","arguments":{"z":1,"a":true}}}]},"#,
        r#"{"role":"tool","tool_call_id":"fixture","content":" ok "} ]}"#,
    );
    let rendered = format!(
        concat!(
            "[gMASK]<sop><|system|>Reasoning Effort: Max",
            "<|system|>\n# Tools\n\nYou may call one or more functions to assist with the user query.\n\n",
            "You are provided with function signatures within <tools></tools> XML tags:\n<tools>\n",
            "{{\"name\": \"Inspect\", \"parameters\": {{\"type\": \"object\"}}}}\n",
            "</tools>\n\nFor each function call, output the function name and arguments within the following XML format:\n",
            "<tool_call>{{function-name}}<arg_key>{{arg-key-1}}</arg_key><arg_value>{{arg-value-1}}</arg_value>",
            "<arg_key>{{arg-key-2}}</arg_key><arg_value>{{arg-value-2}}</arg_value>...</tool_call>",
            "<|user|>Arrange inert objects.{}<|assistant|><think></think>",
            "<tool_call>Inspect<arg_key>a</arg_key><arg_value>true</arg_value>",
            "<arg_key>z</arg_key><arg_value>1</arg_value></tool_call>",
            "<|observation|><tool_response> ok </tool_response>",
        ),
        padding
    );
    let rights = Some(Rights::DatabaseAndContent {
        content: "Fixture content grant",
        database: "Fixture database grant",
    });
    let hashes = [[7; 32], [8; 32]];
    let generator = ReviewedOrigin::Generated {
        model: "fixture-model",
        inputs: &hashes,
        request: [9; 32],
    };
    let sources = [
        ReviewedSource {
            database_material: true,
            rights,
            origin: Some(generator),
            ..source("https://example.invalid/history", history)
        },
        source("https://example.invalid/dialogue", &opening),
    ];
    let parts = [
        whole(1, &opening),
        Part {
            join: ",\r\n",
            ..whole(0, history)
        },
    ];
    let input = FormInput {
        kind: 5,
        transform: CHAT,
        sources: &sources,
        parts: &parts,
    };
    let ids = tokenizer.encode(&rendered).unwrap();
    let approved = [ReviewedGenerator {
        model: "fixture-model",
        open_weight_evidence: "Inert approved roster evidence",
    }];
    let (key, archive) = verify(importer, input, &rendered, &ids, &approved);
    frozen_vector(input.kind, key, &ids);
    cold_replay(directory, key, &archive, input, rendered.as_bytes(), &ids);
    let review = FormReview {
        document: key,
        rendered: rendered.as_bytes(),
        ids: &ids,
        approved_generators: &approved,
    };
    let mut changed = sources;
    changed[0].origin = Some(ReviewedOrigin::Generated {
        model: "unlisted-model",
        inputs: &hashes,
        request: [9; 32],
    });
    assert!(matches!(
        importer.import_form(
            FormInput {
                sources: &changed,
                ..input
            },
            review,
            &mut budget()
        ),
        Err(Error::Invalid("unsupported form generator"))
    ));
    changed[0].origin = Some(ReviewedOrigin::Generated {
        model: "fixture-model",
        inputs: &[],
        request: [9; 32],
    });
    assert!(matches!(
        importer.import_form(
            FormInput {
                sources: &changed,
                ..input
            },
            review,
            &mut budget()
        ),
        Err(Error::Invalid("missing form generator evidence"))
    ));
    changed[0].origin = Some(ReviewedOrigin::Generated {
        model: "fixture-model",
        inputs: &hashes,
        request: [0; 32],
    });
    assert!(matches!(
        importer.import_form(
            FormInput {
                sources: &changed,
                ..input
            },
            review,
            &mut budget()
        ),
        Err(Error::Invalid("missing form generator evidence"))
    ));
}

fn reject(importer: &Importer, input: FormInput<'_>, review: FormReview<'_>, reason: &str) {
    match importer.import_form(input, review, &mut budget()) {
        Err(Error::Invalid(field)) => assert_eq!(field, reason),
        other => panic!("expected {reason}, got {other:?}"),
    }
}

fn ordered_extraction(directory: &Path, importer: &Importer, tokenizer: &Tokenizer) {
    let markers = MARKER.repeat(160);
    let primary = "noise=Ca";
    let secondary = "fe\u{301}\r\nunused";
    let mut sources = [
        source("https://example.invalid/first", primary),
        ReviewedSource {
            origin: Some(ReviewedOrigin::EligibleOpen),
            ..source("https://example.invalid/second", secondary)
        },
        source("https://example.invalid/third", &markers),
    ];
    let parts = [
        Part {
            source: 0,
            start: 6,
            end: 8,
            join: "",
        },
        Part {
            source: 1,
            start: 0,
            end: "fe\u{301}\r\n".len(),
            join: "",
        },
        Part {
            source: 0,
            start: 0,
            end: 5,
            join: "--",
        },
        Part {
            source: 2,
            join: "\n",
            ..whole(2, &markers)
        },
    ];
    let rendered = format!("{ACCENT}--noise\n{markers}");
    let ids = tokenizer.encode(&rendered).unwrap();
    let mut fragment_ids = tokenizer.encode("Ca").unwrap();
    fragment_ids.extend(tokenizer.encode("fe\u{301}\r\n").unwrap());
    assert_ne!(ACCENT_IDS, fragment_ids);
    assert_eq!(tokenizer.decode(&fragment_ids).unwrap(), ACCENT);
    assert!(ids.starts_with(ACCENT_IDS));
    // Give the fixture Source hashes an order different from its archive order.
    let mut order_differs = false;
    for revision in ["r1", "r2", "r3", "r4", "r5", "r6"] {
        sources[0].revision = revision;
        let probe = FormInput {
            kind: 0,
            transform: EXTRACT,
            sources: &sources,
            parts: &parts,
        };
        let (key, objects) = expected_archive(probe, rendered.as_bytes(), &ids);
        let doc = Document::decode_exact(&objects[&key]).unwrap();
        let original = ObjectKey::from_wire(
            ObjectKind::Blob,
            &[&[1, 0, 8][..], primary.as_bytes()].concat(),
        );
        let Some(first) = objects.iter().find_map(|(key, wire)| {
            (key.kind == ObjectKind::Source
                && Source::decode_exact(wire).unwrap().original == original.id)
                .then_some(key.id)
        }) else {
            panic!("primary Source missing");
        };
        if doc.sources.as_slice()[0] != first {
            order_differs = true;
            break;
        }
    }
    assert!(order_differs);
    let input = FormInput {
        kind: 0,
        transform: EXTRACT,
        sources: &sources,
        parts: &parts,
    };
    let approved = [];
    let (key, objects) = verify(importer, input, &rendered, &ids, &approved);
    let order = cold_replay(directory, key, &objects, input, rendered.as_bytes(), &ids);
    assert_ne!(
        order,
        Document::decode_exact(&objects[&key])
            .unwrap()
            .sources
            .as_slice()
    );
    let review = FormReview {
        document: key,
        rendered: rendered.as_bytes(),
        ids: &ids,
        approved_generators: &approved,
    };
    reject(
        importer,
        FormInput {
            transform: "unreviewed-v1",
            ..input
        },
        review,
        "form transformation",
    );
    let mut changed = sources;
    changed[1] = sources[0];
    reject(
        importer,
        FormInput {
            sources: &changed,
            ..input
        },
        review,
        "duplicate form Source",
    );
    reject(
        importer,
        FormInput {
            parts: &[parts[0], parts[2], parts[3]],
            ..input
        },
        review,
        "unused form Source",
    );
    let mut duplicate = parts.to_vec();
    duplicate.push(parts[0]);
    reject(
        importer,
        FormInput {
            parts: &duplicate,
            ..input
        },
        review,
        "duplicate form span",
    );
    for (index, bad) in [
        (
            0,
            Part {
                source: 3,
                ..parts[0]
            },
        ),
        (
            0,
            Part {
                start: 9,
                ..parts[0]
            },
        ),
        (0, Part { end: 9, ..parts[0] }),
        (
            1,
            Part {
                start: 3,
                ..parts[1]
            },
        ),
        (1, Part { end: 3, ..parts[1] }),
    ] {
        let mut edited = parts;
        edited[index] = bad;
        let reason = if bad.source == 3 {
            "form part Source index"
        } else {
            "form UTF-8 span"
        };
        reject(
            importer,
            FormInput {
                parts: &edited,
                ..input
            },
            review,
            reason,
        );
    }
    let mut reordered = parts;
    reordered.swap(0, 1);
    reject(
        importer,
        FormInput {
            parts: &reordered,
            ..input
        },
        review,
        "form rendered bytes differ",
    );
    let mut reordered = sources;
    reordered.swap(0, 1);
    reject(
        importer,
        FormInput {
            sources: &reordered,
            ..input
        },
        review,
        "form rendered bytes differ",
    );
    let mut changed = parts;
    changed[2].join = " --";
    reject(
        importer,
        FormInput {
            parts: &changed,
            ..input
        },
        review,
        "form rendered bytes differ",
    );
    for changed in [
        rendered.replace("e\u{301}", "é"),
        rendered.replace("\r\n", "\n"),
    ] {
        reject(
            importer,
            input,
            FormReview {
                rendered: changed.as_bytes(),
                ..review
            },
            "form rendered bytes differ",
        );
    }
    let mut different_ids = ids.clone();
    different_ids[0] += 1;
    reject(
        importer,
        input,
        FormReview {
            ids: &different_ids,
            ..review
        },
        "form token IDs differ from profile 0",
    );
    let mut different_ids = fragment_ids;
    different_ids.extend_from_slice(&ids[ACCENT_IDS.len()..]);
    reject(
        importer,
        input,
        FormReview {
            ids: &different_ids,
            ..review
        },
        "form token IDs differ from profile 0",
    );

    // Change a byte beyond the secondary span, where render and IDs cannot
    // detect it. Recompute that Blob, Source, provenance wrappers and Document.
    let mut changed = sources;
    changed[1].original = "fe\u{301}\r\nchanged".as_bytes();
    let rewrapped = FormInput {
        sources: &changed,
        ..input
    };
    let (changed_key, changed_objects) = expected_archive(rewrapped, rendered.as_bytes(), &ids);
    assert_ne!(changed_key, key);
    assert_ne!(changed_objects, objects);
    assert!(
        matches!(importer.import_form(rewrapped, review, &mut budget()), Err(Error::WrongCopy(wanted)) if wanted == key)
    );

    for (origin, reason) in [
        (None, "missing form origin"),
        (Some(ReviewedOrigin::Uncertain), "uncertain form origin"),
        (Some(ReviewedOrigin::Mixed), "mixed form origin"),
        (Some(ReviewedOrigin::Excluded), "excluded form origin"),
        (Some(ReviewedOrigin::Unsupported), "unsupported form origin"),
    ] {
        let mut changed = sources;
        changed[2].origin = origin;
        let mut allowance = FormBudget {
            output: 0,
            ..budget()
        };
        let result = importer.import_form(
            FormInput {
                sources: &changed,
                ..input
            },
            review,
            &mut allowance,
        );
        assert!(
            matches!(result, Err(Error::Invalid(got)) if got == reason),
            "{result:?}"
        );
        assert_eq!(allowance.output, 0);
        assert_eq!(allowance.tokenization, usize::MAX);
    }
    assert_objects(
        importer
            .import_form(input, review, &mut budget())
            .unwrap()
            .objects(),
        &objects,
    );
    for change in [
        |source: &mut ReviewedSource<'_>| source.notices = b" \r\n",
        |source: &mut ReviewedSource<'_>| source.license_version = " ",
        |source: &mut ReviewedSource<'_>| source.attribution = "\t",
        |source: &mut ReviewedSource<'_>| source.changes = "",
        |source: &mut ReviewedSource<'_>| source.provenance = " ",
        |source: &mut ReviewedSource<'_>| source.clearance = "",
        |source: &mut ReviewedSource<'_>| source.rights = None,
        |source: &mut ReviewedSource<'_>| source.rights = Some(Rights::ContentOnly { content: "" }),
        |source: &mut ReviewedSource<'_>| {
            source.database_material = true;
            source.rights = Some(Rights::DatabaseAndContent {
                content: "grant",
                database: "",
            })
        },
        |source: &mut ReviewedSource<'_>| {
            source.database_material = true;
            source.rights = Some(Rights::DatabaseAndContent {
                content: "",
                database: "grant",
            })
        },
    ] {
        let mut changed = sources;
        change(&mut changed[1]);
        assert!(matches!(
            importer.import_form(
                FormInput {
                    sources: &changed,
                    ..input
                },
                review,
                &mut budget()
            ),
            Err(Error::Invalid(_))
        ));
    }
    resources(importer, input, review, &objects);
}

fn evidence_preflight(importer: &Importer) {
    let raw = MARKER.repeat(160);
    let rendered = raw.clone() + MARKER;
    let sources = [source("urn:first", &raw), source("urn:last", MARKER)];
    let parts = [whole(0, &raw), whole(1, MARKER)];
    let input = FormInput {
        kind: 0,
        transform: EXTRACT,
        sources: &sources,
        parts: &parts,
    };
    let ids = [154822; 161];
    let (document, expected) = expected_archive(input, rendered.as_bytes(), &ids);
    let review = FormReview {
        document,
        rendered: rendered.as_bytes(),
        ids: &ids,
        approved_generators: &[],
    };
    let last = sources[1];
    let odc = ReviewedSource {
        license: "ODC-By-1.0",
        license_version: "1.0",
        database_material: true,
        ..last
    };
    let dual = Rights::DatabaseAndContent {
        content: "Content grant",
        database: "Database grant",
    };
    let approved = [ReviewedGenerator {
        model: "fixture-open",
        open_weight_evidence: "Reviewed open weights",
    }];
    let generator = |model, inputs| {
        Some(ReviewedOrigin::Generated {
            model,
            inputs,
            request: [2; 32],
        })
    };

    for (changed, roster, reason) in [
        (odc, &approved[..], "missing form database grant"),
        (
            ReviewedSource {
                license: "ODC-By",
                ..odc
            },
            &approved,
            "missing form database grant",
        ),
        (
            ReviewedSource {
                license: "All rights reserved",
                ..last
            },
            &approved,
            "unsupported form license",
        ),
        (
            ReviewedSource {
                license_version: "3.0",
                ..last
            },
            &approved,
            "form license version mismatch",
        ),
        (
            ReviewedSource {
                database_material: true,
                ..last
            },
            &approved,
            "missing form database grant",
        ),
        (
            ReviewedSource {
                rights: Some(dual),
                ..last
            },
            &approved,
            "contradictory form database grant",
        ),
        (
            ReviewedSource {
                rights: Some(Rights::ContentOnly { content: " " }),
                ..last
            },
            &approved,
            "missing form source evidence",
        ),
        (
            ReviewedSource {
                rights: Some(Rights::DatabaseAndContent {
                    content: "yes",
                    database: " ",
                }),
                ..odc
            },
            &approved,
            "missing form database grant",
        ),
        (
            ReviewedSource {
                origin: generator(" ", &[[1; 32]]),
                ..last
            },
            &approved,
            "unsupported form generator",
        ),
        (
            ReviewedSource {
                origin: generator("fixture-open", &[[0; 32]]),
                ..last
            },
            &approved,
            "missing form generator evidence",
        ),
        (
            ReviewedSource {
                origin: generator("fixture-open", &[]),
                ..last
            },
            &approved,
            "missing form generator evidence",
        ),
        (
            ReviewedSource {
                revision: " ",
                ..last
            },
            &approved,
            "missing form revision",
        ),
    ] {
        let input = FormInput {
            sources: &[sources[0], changed],
            ..input
        };
        let (document, _) = expected_archive(input, rendered.as_bytes(), &ids);
        let mut allowance = FormBudget {
            output: 0,
            ..budget()
        };
        let result = importer.import_form(
            input,
            FormReview {
                document,
                approved_generators: roster,
                ..review
            },
            &mut allowance,
        );
        assert!(
            matches!(result, Err(Error::Invalid(got)) if got == reason),
            "{result:?}"
        );
        assert_eq!((allowance.output, allowance.tokenization), (0, usize::MAX));
    }
    let input_with_non_nfc = FormInput {
        sources: &[
            sources[0],
            ReviewedSource {
                revision: "e\u{301}",
                ..last
            },
        ],
        ..input
    };
    let mut allowance = FormBudget {
        output: 0,
        ..budget()
    };
    assert!(matches!(
        importer.import_form(input_with_non_nfc, review, &mut allowance),
        Err(Error::Codec(nacre_codec::Error::NonNfcString))
    ));
    assert_eq!((allowance.output, allowance.tokenization), (0, usize::MAX));
    for name in ["GPT", "Claude", "openai/gpt-5", "a/claude-sonnet"] {
        let roster = [ReviewedGenerator {
            model: name,
            open_weight_evidence: "Synthetic evidence",
        }];
        let generated = [
            sources[0],
            ReviewedSource {
                origin: generator(name, &[[1; 32]]),
                ..last
            },
        ];
        let modified = FormInput {
            sources: &generated,
            ..input
        };
        let (key, _) = expected_archive(modified, rendered.as_bytes(), &ids);
        reject(
            importer,
            modified,
            FormReview {
                document: key,
                approved_generators: &roster,
                ..review
            },
            "excluded form generator in roster",
        );
    }
    let inconsistent = [
        approved[0],
        ReviewedGenerator {
            model: "z",
            open_weight_evidence: " ",
        },
    ];
    let modified = FormInput {
        sources: &[
            sources[0],
            ReviewedSource {
                origin: generator("fixture-open", &[[1; 32]]),
                ..last
            },
        ],
        ..input
    };
    reject(
        importer,
        modified,
        FormReview {
            approved_generators: &inconsistent,
            ..review
        },
        "invalid form generator roster",
    );
    verify(
        importer,
        FormInput {
            sources: &[
                sources[0],
                ReviewedSource {
                    rights: Some(dual),
                    ..odc
                },
            ],
            ..input
        },
        &rendered,
        &ids,
        &approved,
    );
    verify(
        importer,
        FormInput {
            sources: &[
                sources[0],
                ReviewedSource {
                    license: "ODC-By",
                    rights: Some(dual),
                    ..odc
                },
            ],
            ..input
        },
        &rendered,
        &ids,
        &approved,
    );
    assert_objects(
        importer
            .import_form(input, review, &mut budget())
            .unwrap()
            .objects(),
        &expected,
    );
}

fn work_and_reservations(importer: &Importer) {
    let raw = MARKER.repeat(160);
    let source = source("urn:tiny", &raw);
    let input = FormInput {
        kind: 0,
        transform: EXTRACT,
        sources: &[source],
        parts: &[whole(0, &raw)],
    };
    let ids = [154822; 160];
    let (document, objects) = expected_archive(input, raw.as_bytes(), &ids);
    let review = FormReview {
        document,
        rendered: raw.as_bytes(),
        ids: &ids,
        approved_generators: &[],
    };
    let zero = FormBudget {
        rows: 0,
        visits: 0,
        copied: 0,
        tokenization: 0,
        retained: 0,
        output: 0,
    };
    let mut max_ids = vec![0; 1_048_576];
    for tail in [0, 154_880] {
        max_ids[1_048_575] = tail;
        let mut allowance = zero;
        assert!(matches!(
            importer.import_form(
                input,
                FormReview {
                    ids: &max_ids,
                    ..review
                },
                &mut allowance
            ),
            Err(Error::Limit("form input rows"))
        ));
        assert_eq!(allowance, zero);
    }
    let mut allowance = FormBudget {
        retained: 8192,
        tokenization: 1120,
        ..budget()
    };
    assert!(matches!(
        importer.import_form(input, review, &mut allowance),
        Err(Error::Limit("form retained bytes"))
    ));
    assert_eq!(
        (allowance.tokenization, allowance.output),
        (1120, usize::MAX)
    );
    allowance.retained = usize::MAX;
    assert_objects(
        importer
            .import_form(input, review, &mut allowance)
            .unwrap()
            .objects(),
        &objects,
    );

    let wire = objects.values().map(Vec::len).sum();
    let mut allowance = FormBudget {
        copied: 1120 + 640,
        output: wire,
        ..budget()
    };
    assert!(matches!(
        importer.import_form(input, review, &mut allowance),
        Err(Error::Limit("form copied bytes"))
    ));
    assert_eq!(allowance.output, wire);
    allowance.copied = usize::MAX;
    assert_objects(
        importer
            .import_form(input, review, &mut allowance)
            .unwrap()
            .objects(),
        &objects,
    );
    assert_eq!(allowance.output, 0);

    let names: Vec<_> = (0..16).map(|i| format!("urn:{i:02}")).collect();
    let notice = vec![b'x'; 1_048_576];
    let parts: Vec<_> = (0..16)
        .map(|source| Part {
            source,
            start: 0,
            end: 70,
            join: "",
        })
        .collect();
    // The short call performs two full visits to the 1 MiB notice.
    // The long call exceeds 15 MiB in UTF-8 validation alone.
    let independent_work = 4_194_304;
    for copies in [1, 15] {
        let sources: Vec<_> = names
            .iter()
            .enumerate()
            .map(|(i, name)| ReviewedSource {
                uri: name,
                notices: if i < copies { &notice } else { b"n" },
                ..source
            })
            .collect();
        let input = FormInput {
            sources: &sources,
            parts: &parts,
            ..input
        };
        let (key, expected) = expected_archive(input, raw.as_bytes(), &ids);
        let result = importer.import_form(
            input,
            FormReview {
                document: key,
                ..review
            },
            &mut FormBudget {
                visits: independent_work,
                ..budget()
            },
        );
        if copies == 1 {
            assert_objects(result.unwrap().objects(), &expected);
        } else {
            assert!(
                matches!(result, Err(Error::Limit("form source visits"))),
                "{result:?}"
            );
        }
    }
}

type MeterField = (&'static str, fn(&mut FormBudget) -> &mut usize);

const METER_FIELDS: [MeterField; 6] = [
    ("form input rows", |budget| &mut budget.rows),
    ("form source visits", |budget| &mut budget.visits),
    ("form copied bytes", |budget| &mut budget.copied),
    ("form tokenization bytes", |budget| &mut budget.tokenization),
    ("form retained bytes", |budget| &mut budget.retained),
    ("form output bytes", |budget| &mut budget.output),
];

fn finite_meters(importer: &Importer, tokenizer: &Tokenizer) {
    // One source and one whole-span part. Extraction has 1120 bytes and 160
    // IDs. Chat parses 1163 bytes, renders 1171 and returns 170 IDs. The
    // independent writer gives 2238 and 3489 bytes of distinct wires.
    let marker = MARKER.repeat(160);
    for (chat, expected) in [
        (
            false,
            FormBudget {
                rows: 3,
                visits: 16_390,
                copied: 3998,
                tokenization: 1120,
                retained: 1_213_808,
                output: 2238,
            },
        ),
        (
            true,
            FormBudget {
                rows: 3,
                visits: 15_958,
                copied: 6503,
                tokenization: 2334,
                retained: 100_962_459,
                output: 3489,
            },
        ),
    ] {
        let raw = if chat {
            format!(r#"{{"messages":[{{"role":"user","content":"{marker}"}}]}}"#)
        } else {
            marker.clone()
        };
        let rendered = if chat {
            format!("[gMASK]<sop><|system|>Reasoning Effort: Max<|user|>{marker}")
        } else {
            marker.clone()
        };
        let ids = tokenizer.encode(&rendered).unwrap();
        let input = FormInput {
            kind: 4,
            transform: if chat { CHAT } else { EXTRACT },
            sources: &[source("urn:tiny", &raw)],
            parts: &[whole(0, &raw)],
        };
        let (document, objects) = expected_archive(input, rendered.as_bytes(), &ids);
        let review = FormReview {
            document,
            rendered: rendered.as_bytes(),
            ids: &ids,
            approved_generators: &[],
        };
        assert_eq!(
            objects.values().map(Vec::len).sum::<usize>(),
            expected.output
        );
        let render_copies = if chat { rendered.len() } else { 0 };
        assert_eq!(
            raw.len() + render_copies + 4 * ids.len() + expected.output,
            expected.copied
        );

        for (name, field) in METER_FIELDS {
            let demand = *field(&mut { expected });
            for supplied in [0, demand - 1, demand, demand + 1] {
                let mut allowance = budget();
                *field(&mut allowance) = supplied;
                let result = importer.import_form(input, review, &mut allowance);
                if supplied < demand {
                    assert!(
                        matches!(result, Err(Error::Limit(resource)) if resource == name),
                        "{result:?}"
                    );
                } else {
                    assert_objects(result.unwrap().objects(), &objects);
                    assert_eq!(*field(&mut allowance), supplied - demand);
                }
            }
        }
        let mut exact = expected;
        assert_objects(
            importer
                .import_form(input, review, &mut exact)
                .unwrap()
                .objects(),
            &objects,
        );
        for (_, field) in METER_FIELDS {
            assert_eq!(*field(&mut exact), 0);
        }
    }
}

fn import_mixed_tool_response(importer: &Importer, tokenizer: &Tokenizer) {
    let pad = MARKER.repeat(160);
    let raw = |tools: &str| {
        format!(
            r#"{{"tools":{tools},"messages":[{{"role":"user","content":"{pad}"}},{{"role":"tool","content":[{{"name":"A","type":"tool_reference","output":"ok"}}]}}]}}"#
        )
    };
    let with_tool = raw(r#"[{"name":"A"}]"#);
    let rendered = tokenizer.render_chat_json(with_tool.as_bytes()).unwrap();
    assert_eq!(rendered.len(), 1710);
    assert!(rendered.ends_with(
        "<|observation|><tool_response><tools>\n{\"name\": \"A\"}\n</tools></tool_response>"
    ));
    let ids = tokenizer.encode(&rendered).unwrap();
    let input = FormInput {
        kind: 5,
        transform: CHAT,
        sources: &[source("urn:tiny", &with_tool)],
        parts: &[whole(0, &with_tool)],
    };
    verify(importer, input, &rendered, &ids, &[]);

    // The pinned template emits the same response when a later item has
    // an output but no reference name. Build the review from those bytes.
    let mixed = with_tool.replace(r#""output":"ok"}]"#, r#""output":"ok"},{"output":"two"}]"#);
    assert_ne!(mixed, with_tool);
    verify(
        importer,
        FormInput {
            sources: &[source("urn:tiny", &mixed)],
            parts: &[whole(0, &mixed)],
            ..input
        },
        &rendered,
        &ids,
        &[],
    );

    let without_tool = raw("[]");
    let input = FormInput {
        sources: &[source("urn:tiny", &without_tool)],
        parts: &[whole(0, &without_tool)],
        ..input
    };
    let old_text = format!(
        "[gMASK]<sop><|system|>Reasoning Effort: Max<|user|>{pad}<|observation|><tool_response>ok</tool_response>"
    );
    let ids = tokenizer.encode(&old_text).unwrap();
    assert_eq!(ids.len(), 174);
    let (document, _) = expected_archive(input, old_text.as_bytes(), &ids);
    let review = FormReview {
        document,
        rendered: old_text.as_bytes(),
        ids: &ids,
        approved_generators: &[],
    };
    let mut allowance = budget();
    assert!(matches!(
        importer.import_form(input, review, &mut allowance),
        Err(Error::Text(nacre_text::Error::Invalid(
            "tool reference requires tools"
        )))
    ));
    let prefix = old_text.split_once("ok</tool_response>").unwrap().0;
    assert_eq!(
        usize::MAX - allowance.copied,
        without_tool.len() + prefix.len()
    );
    assert_eq!(usize::MAX - allowance.tokenization, without_tool.len());
    assert_eq!(allowance.output, usize::MAX);
}

fn assistant_array_review_cutoff(importer: &Importer) {
    let prefix = b"[gMASK]<sop><|system|>Reasoning Effort: Max<|assistant|>";
    for part_len in [1, 8192, 65536] {
        let raw = format!(
            r#"{{"messages":[{{"role":"assistant","content":[{{"type":"text","text":"{}"}}]}}]}}"#,
            "q".repeat(part_len)
        );
        let input = FormInput {
            kind: 5,
            transform: CHAT,
            sources: &[source("urn:tiny", &raw)],
            parts: &[whole(0, &raw)],
        };
        let review = FormReview {
            document: ObjectKey::new(ObjectKind::Document, [0; 32]),
            rendered: prefix,
            ids: &[154822; 160],
            approved_generators: &[],
        };
        let demand = raw.len() + prefix.len();
        for copied in [demand - 1, demand, demand + 1] {
            let mut allowance = FormBudget { copied, ..budget() };
            let result = importer.import_form(input, review, &mut allowance);
            if copied < demand {
                assert!(matches!(result, Err(Error::Limit("form copied bytes"))));
            } else {
                assert!(matches!(
                    result,
                    Err(Error::Invalid("form rendered bytes differ"))
                ));
                assert_eq!(allowance.copied, copied - demand);
            }
            assert_eq!(usize::MAX - allowance.tokenization, raw.len());
            assert_eq!(allowance.output, usize::MAX);
        }
    }
}

fn import_text_first_tool_responses(importer: &Importer, tokenizer: &Tokenizer) {
    let user = serde_json::json!({"role":"user","content":MARKER.repeat(160)});
    let text = serde_json::json!({"type":"text","text":"X"});
    for (tools, content, bytes, id_count) in [
        (
            serde_json::json!([{"name":"A"}]),
            serde_json::json!([text,{"type":"tool_reference","name":"A"}]),
            1681,
            276,
        ),
        (
            serde_json::json!([]),
            serde_json::json!([{"output":[text,{"output":"two"}]}]),
            1218,
            174,
        ),
    ] {
        let prefix_input = serde_json::json!({"messages":[user],"tools":tools}).to_string();
        let prefix = tokenizer.render_chat_json(prefix_input.as_bytes()).unwrap();
        let rendered = format!("{prefix}<|observation|><tool_response>X</tool_response>");
        let ids = tokenizer.encode(&rendered).unwrap();
        assert_eq!((rendered.len(), ids.len()), (bytes, id_count));
        let raw = serde_json::json!({
            "messages":[user,{"role":"tool","content":content}],"tools":tools
        })
        .to_string();
        let input = FormInput {
            kind: 5,
            transform: CHAT,
            sources: &[source("urn:tiny", &raw)],
            parts: &[whole(0, &raw)],
        };
        verify(importer, input, &rendered, &ids, &[]);
    }
}

fn explicit_reasoning_review_cutoff(importer: &Importer) {
    let prefix = b"[gMASK]<sop><|system|>Reasoning Effort: Max<|assistant|><think>";
    for part_len in [1, 8192, 65536] {
        let raw = serde_json::json!({"messages":[{"role":"assistant",
            "reasoning_content":"x",
            "content":[{"type":"text","text":" ".repeat(part_len)}]
        }]})
        .to_string();
        let input = FormInput {
            kind: 5,
            transform: CHAT,
            sources: &[source("urn:tiny", &raw)],
            parts: &[whole(0, &raw)],
        };
        let review = FormReview {
            document: ObjectKey::new(ObjectKind::Document, [0; 32]),
            rendered: &[b'x'; 71],
            ids: &[154822; 160],
            approved_generators: &[],
        };
        let demand = raw.len() + prefix.len();
        let review_sized = raw.len() + review.rendered.len();
        for copied in [
            demand - 1,
            demand,
            demand + 1,
            review_sized - 1,
            review_sized,
            review_sized + 1,
        ] {
            let mut allowance = FormBudget { copied, ..budget() };
            let result = importer.import_form(input, review, &mut allowance);
            if copied < demand {
                assert!(matches!(result, Err(Error::Limit("form copied bytes"))));
            } else {
                assert!(matches!(
                    result,
                    Err(Error::Invalid("form rendered bytes differ"))
                ));
                assert_eq!(allowance.copied, copied - demand);
            }
            assert_eq!(usize::MAX - allowance.tokenization, raw.len());
            assert_eq!(allowance.output, usize::MAX);
        }
    }
}

fn reference_dialogue(matches: usize, second_tool: bool) -> String {
    let refs = (0..16)
        .map(|index| {
            let name = if index < matches { 'A' } else { 'B' };
            format!(r#"{{"name":"{name}","type":"tool_reference"}}"#)
        })
        .collect::<Vec<_>>()
        .join(",");
    let description = "q".repeat(1024);
    let extra = if second_tool {
        r#",{"name":"B","defer_loading":true}"#
    } else {
        ""
    };
    format!(
        r#"{{"tools":[{{"name":"A","description":"{description}","defer_loading":true}}{extra}],"messages":[{{"role":"tool","content":[{refs}]}}]}}"#
    )
}

fn rejected_render_work(importer: &Importer, tokenizer: &Tokenizer) {
    let mut previous = 0;
    for (matches, full) in [(1, 1611), (8, 9010), (16, 17466)] {
        let raw = reference_dialogue(matches, false);
        assert_eq!(raw.len(), 1719);
        assert_eq!(
            tokenizer.render_chat_json(raw.as_bytes()).unwrap().len(),
            full
        );
        let input = FormInput {
            kind: 5,
            transform: CHAT,
            sources: &[source("urn:tiny", &raw)],
            parts: &[whole(0, &raw)],
        };
        for limit in [1, full - 1] {
            let rendered = vec![b'x'; limit];
            let review = FormReview {
                document: ObjectKey::new(ObjectKind::Document, [0; 32]),
                rendered: &rendered,
                ids: &[154822; 160],
                approved_generators: &[],
            };
            let mut allowance = FormBudget {
                tokenization: raw.len() + limit,
                ..budget()
            };
            assert!(matches!(
                importer.import_form(input, review, &mut allowance),
                Err(Error::Invalid("form rendered bytes differ"))
            ));
            assert_eq!(allowance.tokenization, limit);
            assert_eq!(usize::MAX - allowance.copied, raw.len() + limit);
            assert_eq!(allowance.output, usize::MAX);
            let visits = usize::MAX - allowance.visits;
            if limit == 1 {
                // 7449 ingress visits and one attempt to write the profile 0 prefix.
                assert_eq!(visits, 7450);
            } else {
                assert!(visits > previous);
                previous = visits;
            }
        }
    }

    let original = reference_dialogue(1, true);
    let (rendered, ids) = tokenizer
        .render_and_encode_chat_json(original.as_bytes())
        .unwrap();
    assert_eq!(
        (original.len(), rendered.len(), ids.len()),
        (1753, 1821, 727)
    );
    let input = FormInput {
        kind: 5,
        transform: CHAT,
        sources: &[source("urn:tiny", &original)],
        parts: &[whole(0, &original)],
    };
    let (document, expected) = expected_archive(input, rendered.as_bytes(), &ids);
    let review = FormReview {
        document,
        rendered: rendered.as_bytes(),
        ids: &ids,
        approved_generators: &[],
    };
    assert_objects(
        importer
            .import_form(input, review, &mut budget())
            .unwrap()
            .objects(),
        &expected,
    );

    // Each mismatch shares the same emitted prefix. There are 9785 ingress
    // visits and 1348 rendering visits, with 1753 + 1821 bytes copied.
    let changes = [2, 8, 16].map(|count| reference_dialogue(count, true));
    for (name, field, per_attempt) in [
        ("form source visits", METER_FIELDS[1].1, 11_133),
        ("form copied bytes", METER_FIELDS[2].1, 3574),
    ] {
        let total = changes.len() * per_attempt;
        for supplied in [total - 1, total, total + 1] {
            let mut allowance = budget();
            *field(&mut allowance) = supplied;
            for (index, raw) in changes.iter().enumerate() {
                let changed = FormInput {
                    sources: &[source("urn:tiny", raw)],
                    parts: &[whole(0, raw)],
                    ..input
                };
                let before = allowance.tokenization;
                let result = importer.import_form(changed, review, &mut allowance);
                assert_eq!(before - allowance.tokenization, raw.len());
                assert_eq!(allowance.output, usize::MAX);
                if index + 1 == changes.len() && supplied < total {
                    assert!(
                        matches!(result, Err(Error::Limit(resource)) if resource == name),
                        "{result:?}"
                    );
                    assert!(*field(&mut allowance) < per_attempt);
                } else {
                    assert!(
                        matches!(result, Err(Error::Invalid("form rendered bytes differ"))),
                        "{result:?}"
                    );
                    assert_eq!(*field(&mut allowance), supplied - (index + 1) * per_attempt);
                }
            }
        }
    }
}

fn resources(importer: &Importer, input: FormInput<'_>, review: FormReview<'_>, objects: &Objects) {
    let mut after = budget();
    importer.import_form(input, review, &mut after).unwrap();
    assert_eq!(
        usize::MAX - after.rows,
        1 + input.sources.len() + input.parts.len()
    );
    assert_eq!(usize::MAX - after.tokenization, review.rendered.len());
    assert_eq!(
        usize::MAX - after.output,
        objects.values().map(Vec::len).sum::<usize>()
    );

    let tail = MARKER.repeat(256);
    let uris: Vec<_> = (0..8)
        .map(|index| format!("https://example.invalid/larger/{index}"))
        .collect();
    let sources: Vec<_> = uris.iter().map(|uri| source(uri, &tail)).collect();
    let parts: Vec<_> = (0..sources.len())
        .map(|index| whole(index, &tail))
        .collect();
    let larger = FormInput {
        kind: 6,
        sources: &sources,
        parts: &parts,
        ..input
    };
    let longer = tail.repeat(sources.len());
    let ids = vec![GMASK; 2048];
    let (document, expected) = expected_archive(larger, longer.as_bytes(), &ids);
    let larger_review = FormReview {
        document,
        ids: &ids,
        rendered: longer.as_bytes(),
        ..review
    };
    let mut larger_after = budget();
    assert_objects(
        importer
            .import_form(larger, larger_review, &mut larger_after)
            .unwrap()
            .objects(),
        &expected,
    );

    for (name, field) in METER_FIELDS {
        let demand = usize::MAX - *field(&mut after);
        assert!(demand > 0);
        for provided in [demand - 1, demand, demand + 1] {
            let mut allowance = budget();
            *field(&mut allowance) = provided;
            let result = importer.import_form(input, review, &mut allowance);
            if provided < demand {
                assert!(
                    matches!(result, Err(Error::Limit(field)) if field == name),
                    "{name}: {result:?}"
                );
            } else {
                assert_objects(result.unwrap().objects(), objects);
                assert_eq!(*field(&mut allowance), provided - demand);
            }
        }
        let mut allowance = budget();
        *field(&mut allowance) = 2 * demand - 1;
        importer.import_form(input, review, &mut allowance).unwrap();
        assert!(
            matches!(importer.import_form(input, review, &mut allowance), Err(Error::Limit(field)) if field == name)
        );
        *field(&mut allowance) = demand;
        assert_objects(
            importer
                .import_form(input, review, &mut allowance)
                .unwrap()
                .objects(),
            objects,
        );
        let mut remaining = usize::MAX;
        assert!(
            matches!(FormBudget::charge(&mut remaining, usize::MAX, 2, name), Err(Error::Limit(field)) if field == name)
        );
        assert_eq!(remaining, usize::MAX);
        let mut allowance = budget();
        *field(&mut allowance) = demand;
        assert!(matches!(
            importer.import_form(larger, larger_review, &mut allowance),
            Err(Error::Limit(field)) if field == name,
        ));
        let larger_demand = usize::MAX - *field(&mut larger_after);
        assert!(larger_demand > demand);
        *field(&mut allowance) = larger_demand;
        assert_objects(
            importer
                .import_form(larger, larger_review, &mut allowance)
                .unwrap()
                .objects(),
            &expected,
        );
    }
}

fn limits(importer: &Importer) {
    let cap = [128, 2048, 256, 64, 2048, 4096];
    for (index, maximum) in cap.into_iter().enumerate() {
        for size in [0, 1, 2, maximum - 1, maximum, maximum + 1] {
            let mut fields = [1; 6];
            fields[index] = size;
            assert_eq!(
                source_wire_len(fields).is_ok(),
                (1..=maximum).contains(&size)
            );
        }
    }
    for (kind, maximum) in [
        (ObjectKind::Blob, 16_777_222),
        (ObjectKind::Source, 16_384),
        (ObjectKind::Document, 16_777_216),
    ] {
        for size in [0, 1, 2, maximum - 1, maximum, maximum + 1] {
            assert_eq!(
                checked_wire_len(kind, size).is_ok(),
                (1..=maximum).contains(&size)
            );
        }
    }
    for data in [0, 1, 2, MAX_BYTES - 1, MAX_BYTES, MAX_BYTES + 1] {
        assert_eq!(blob_wire_len(data).is_ok(), (1..=MAX_BYTES).contains(&data));
    }
    assert_eq!(blob_wire_len(MAX_BYTES).unwrap(), 16_777_222);
    assert!(checked_sum([usize::MAX, 1]).is_err());
    for size in [0, 1, 2, 4095, 4096, 4097] {
        assert_eq!(
            document_wire_len(0, size, 160).is_ok(),
            (1..=4096).contains(&size)
        );
    }
    for kind in 0..=6 {
        let minimum = if kind == 6 { 2048 } else { 160 };
        for size in [minimum - 1, minimum, minimum + 1] {
            assert_eq!(document_wire_len(kind, 1, size).is_ok(), size >= minimum);
        }
    }
    for id in [0, 1, VOCAB_SIZE - 1, VOCAB_SIZE, VOCAB_SIZE + 1] {
        assert_eq!(check_ids(&[id]).is_ok(), id < VOCAB_SIZE);
    }
    assert!(document_wire_len(7, 1, 160).is_err());
    for count in [2 * MAX_TOKENS - 1, 2 * MAX_TOKENS, 2 * MAX_TOKENS + 1] {
        let wire = document_wire(&[[1; 32]], [2; 32], &vec![0; count]);
        assert_eq!(
            Document::decode_exact(&wire).is_ok(),
            count <= 2 * MAX_TOKENS
        );
        assert_eq!(
            document_wire_len(6, 1, count).is_ok(),
            count <= 2 * MAX_TOKENS
        );
    }

    let text = MARKER.repeat(160);
    let parts = [whole(0, &text)];
    let sources = [source("https://example.invalid/bounds", &text)];
    let input = FormInput {
        kind: 0,
        transform: EXTRACT,
        sources: &sources,
        parts: &parts,
    };
    let ids = vec![GMASK; 160];
    let approved = [];
    for size in [0, 1, 2, MAX_BYTES - 1, MAX_BYTES, MAX_BYTES + 1] {
        let notices = vec![b'N'; size];
        let sources = [ReviewedSource {
            notices: &notices,
            ..sources[0]
        }];
        let modified = FormInput {
            sources: &sources,
            ..input
        };
        if (1..=MAX_BYTES).contains(&size) {
            verify(importer, modified, &text, &ids, &approved);
        } else {
            let review = FormReview {
                document: ObjectKey::new(ObjectKind::Document, [0; 32]),
                rendered: text.as_bytes(),
                ids: &ids,
                approved_generators: &approved,
            };
            if size == 0 {
                reject(importer, modified, review, "empty form Blob");
            } else {
                assert_length_limit(importer, modified, review, size, 16_777_216);
            }
        }
    }

    let (key, objects) = expected_archive(input, text.as_bytes(), &ids);
    let doc = Document::decode_exact(&objects[&key]).unwrap();
    let record = Source::decode_exact(
        &objects[&ObjectKey::new(ObjectKind::Source, doc.sources.as_slice()[0])],
    )
    .unwrap();
    let evidence =
        Blob::decode_exact(&objects[&ObjectKey::new(ObjectKind::Blob, record.provenance)]).unwrap();
    let old_len = sources[0].provenance.len();
    assert!(old_len < 128);
    // Replacing a one-byte field count with a four-byte count adds three
    // bytes in addition to the changes in payload length.
    let fixed = evidence.data.as_slice().len() - old_len + 3;
    for size in [MAX_BYTES - 1, MAX_BYTES, MAX_BYTES + 1] {
        let evidence = "p".repeat(size - fixed);
        let sources = [ReviewedSource {
            provenance: &evidence,
            ..sources[0]
        }];
        let modified = FormInput {
            sources: &sources,
            ..input
        };
        let review = FormReview {
            document: key,
            rendered: text.as_bytes(),
            ids: &ids,
            approved_generators: &approved,
        };
        if size <= MAX_BYTES {
            let (_, archive) = verify(importer, modified, &text, &ids, &approved);
            assert!(archive.values().any(|wire| wire.len() == size + 6));
        } else {
            assert!(
                matches!(importer.import_form(modified, review, &mut budget()), Err(Error::Codec(nacre_codec::Error::LengthLimit { length, max })) if length == size as u64 && max == MAX_BYTES)
            );
        }
    }
}

fn import_boundaries(importer: &Importer, tokenizer: &Tokenizer) {
    let text = MARKER.repeat(160);
    let parts = [whole(0, &text)];
    let baseline = source("https://example.invalid/bounds", &text);
    let ids = vec![GMASK; 160];
    let approved = [];
    let empty_review = FormReview {
        document: ObjectKey::new(ObjectKind::Document, [0; 32]),
        rendered: text.as_bytes(),
        ids: &ids,
        approved_generators: &approved,
    };
    for (field, maximum) in [128, 2048, 256, 64, 2048].into_iter().enumerate() {
        for size in [0, 1, 2, maximum - 1, maximum, maximum + 1] {
            let value = "M".repeat(size);
            let mut item = baseline;
            match field {
                0 => item.corpus = &value,
                1 => item.uri = &value,
                2 => item.revision = &value,
                3 => item.license = &value,
                4 => item.license_uri = &value,
                _ => unreachable!(),
            }
            let sources = [item];
            let input = FormInput {
                kind: 0,
                transform: EXTRACT,
                sources: &sources,
                parts: &parts,
            };
            if size > maximum {
                assert_length_limit(importer, input, empty_review, size, maximum);
            } else if size == 0 {
                let reason = [
                    "missing form corpus",
                    "missing form source URI",
                    "missing form revision",
                    "missing form license",
                    "missing form license URI",
                ][field];
                reject(importer, input, empty_review, reason);
            } else if field == 3 {
                reject(importer, input, empty_review, "unsupported form license");
            } else {
                verify(importer, input, &text, &ids, &approved);
            }
        }
    }
    let original = "abcd";
    let sources = [
        baseline,
        source("https://example.invalid/endpoints", original),
    ];
    for (start, end, expected) in [
        (0, 0, None),
        (0, 1, Some("a")),
        (0, 2, Some("ab")),
        (0, 4, Some("abcd")),
        (1, 4, Some("bcd")),
        (3, 4, Some("d")),
        (0, 3, Some("abc")),
        (0, 5, None),
        (4, 4, None),
        (5, 4, None),
        (usize::MAX, 4, None),
        (0, usize::MAX, None),
    ] {
        let parts = [
            parts[0],
            Part {
                source: 1,
                start,
                end,
                join: "",
            },
        ];
        let input = FormInput {
            kind: 0,
            transform: EXTRACT,
            sources: &sources,
            parts: &parts,
        };
        if let Some(selected) = expected {
            let rendered = format!("{text}{selected}");
            let mut ids = ids.clone();
            ids.extend(tokenizer.encode(selected).unwrap());
            verify(importer, input, &rendered, &ids, &approved);
        } else {
            reject(importer, input, empty_review, "form UTF-8 span");
        }
    }
    for count in [0, 1, 2, 4095, 4096, 4097] {
        let names: Vec<_> = (0..count)
            .map(|index| format!("https://example.invalid/roster/{index}"))
            .collect();
        let sources: Vec<_> = names.iter().map(|name| source(name, &text)).collect();
        // A small first span from each tail source keeps re-encoding cheap
        // while exercising a complete archive at the largest legal roster.
        let parts: Vec<_> = (0..count)
            .map(|index| Part {
                source: index,
                start: 0,
                end: if index == 0 { text.len() } else { MARKER.len() },
                join: "",
            })
            .collect();
        let input = FormInput {
            kind: 0,
            transform: EXTRACT,
            sources: &sources,
            parts: &parts,
        };
        if (1..=4096).contains(&count) {
            let total = 160 + count - 1;
            verify(
                importer,
                input,
                &MARKER.repeat(total),
                &vec![GMASK; total],
                &approved,
            );
        } else if count == 0 {
            reject(importer, input, empty_review, "empty form Source roster");
        } else {
            assert_length_limit(importer, input, empty_review, count, 4096);
        }
    }
    for (kind, minimum) in [(0, 160), (6, 2048)] {
        for length in [minimum - 1, minimum, minimum + 1] {
            let rendered = MARKER.repeat(length);
            let sources = [source("https://example.invalid/window", &rendered)];
            let parts = [whole(0, &rendered)];
            let input = FormInput {
                kind,
                transform: EXTRACT,
                sources: &sources,
                parts: &parts,
            };
            let ids = vec![GMASK; length];
            if length >= minimum {
                verify(importer, input, &rendered, &ids, &approved);
            } else {
                reject(
                    importer,
                    input,
                    FormReview {
                        rendered: rendered.as_bytes(),
                        ids: &ids,
                        ..empty_review
                    },
                    "form loss window",
                );
            }
        }
    }
}

fn pinned_files(directory: &Path) {
    let scratch = Scratch::new();
    for artifact in ARTIFACTS {
        fs::copy(directory.join(artifact.name), scratch.0.join(artifact.name)).unwrap();
    }
    for artifact in ARTIFACTS {
        let path = scratch.0.join(artifact.name);
        let mut valid = fs::read(&path).unwrap();
        fs::remove_file(&path).unwrap();
        assert!(
            matches!(Importer::load(&scratch.0), Err(Error::Text(nacre_text::Error::Io(error))) if error.kind() == io::ErrorKind::NotFound)
        );
        valid[0] ^= 1;
        fs::write(&path, &valid).unwrap();
        assert!(
            matches!(Importer::load(&scratch.0), Err(Error::Text(nacre_text::Error::Pin(name))) if name == artifact.name)
        );
        valid[0] ^= 1;
        fs::write(&path, &valid).unwrap();
    }
    assert!(Importer::load(&scratch.0).is_ok());
}

fn chat_boundaries(tokenizer: &Tokenizer) {
    fn repeat_rows(row: &str, count: usize) -> String {
        std::iter::repeat_n(row, count)
            .collect::<Vec<_>>()
            .join(",")
    }

    let render = |text: &str| tokenizer.render_chat_json(text.as_bytes());
    assert!(render("").is_err());
    assert!(render(" ").is_err());
    assert!(tokenizer.encode("").unwrap().is_empty());
    assert_eq!(tokenizer.encode("a").unwrap().len(), 1);
    assert!(parse_json(b"0").is_ok());
    let minimal = r#"{"messages":[]}"#;
    assert_eq!(
        render(minimal).unwrap(),
        "[gMASK]<sop><|system|>Reasoning Effort: Max"
    );
    for length in [MAX_BYTES - 1, MAX_BYTES, MAX_BYTES + 1] {
        let padded = format!("{minimal}{}", " ".repeat(length - minimal.len()));
        assert_eq!(render(&padded).is_ok(), length <= MAX_BYTES);
    }
    for n in [0, 1, MAX_MESSAGES - 1, MAX_MESSAGES, MAX_MESSAGES + 1] {
        let rows = repeat_rows(r#"{"role":"user","content":""}"#, n);
        assert_eq!(
            render(&format!(r#"{{"messages":[{rows}]}}"#)).is_ok(),
            n <= MAX_MESSAGES
        );
    }
    for n in [0, 1, MAX_FANOUT - 1, MAX_FANOUT, MAX_FANOUT + 1] {
        let rows = repeat_rows(r#""""#, n);
        assert_eq!(
            render(&format!(
                r#"{{"messages":[{{"role":"user","content":[{rows}]}}]}}"#
            ))
            .is_ok(),
            n <= MAX_FANOUT
        );
        let fields = (0..n)
            .map(|key| format!(r#""k{key}":null"#))
            .collect::<Vec<_>>()
            .join(",");
        assert_eq!(
            parse_json(format!("{{{fields}}}").as_bytes()).is_ok(),
            n <= MAX_FANOUT
        );
    }
    for n in [0, 1, MAX_TOOLS - 1, MAX_TOOLS, MAX_TOOLS + 1] {
        let rows = repeat_rows(r#"{"name":"Inspect","defer_loading":true}"#, n);
        assert_eq!(
            render(&format!(r#"{{"messages":[],"tools":[{rows}]}}"#)).is_ok(),
            n <= MAX_TOOLS
        );
    }
    for n in [0, 1, MAX_CALLS - 1, MAX_CALLS, MAX_CALLS + 1] {
        let rows = repeat_rows(r#"{"name":"Inspect","arguments":{}}"#, n);
        assert_eq!(
            render(&format!(
                r#"{{"messages":[{{"role":"assistant","tool_calls":[{rows}]}}]}}"#
            ))
            .is_ok(),
            n <= MAX_CALLS
        );
    }
    for n in [0, 1, MAX_ARGUMENTS - 1, MAX_ARGUMENTS, MAX_ARGUMENTS + 1] {
        let fields = (0..n)
            .map(|key| format!(r#""k{key}":null"#))
            .collect::<Vec<_>>()
            .join(",");
        let input = format!(
            r#"{{"messages":[{{"role":"assistant","tool_calls":[{{"name":"Inspect","arguments":{{{fields}}}}}]}}]}}"#
        );
        assert_eq!(render(&input).is_ok(), n <= MAX_ARGUMENTS);
    }
    for n in [0, 1, MAX_DEPTH - 1, MAX_DEPTH, MAX_DEPTH + 1] {
        let value = format!("{}0{}", "[".repeat(n), "]".repeat(n));
        assert_eq!(parse_json(value.as_bytes()).is_ok(), n <= MAX_DEPTH);
    }
    let enclosing_depth = 6;
    for depth in [MAX_DEPTH - 1, MAX_DEPTH, MAX_DEPTH + 1] {
        let nested = depth - enclosing_depth;
        let value = format!("{}0{}", "[".repeat(nested), "]".repeat(nested));
        let input = format!(
            r#"{{"messages":[{{"role":"assistant","tool_calls":[{{"name":"Inspect","arguments":{{"n":{value}}}}}]}}]}}"#
        );
        assert_eq!(render(&input).is_ok(), depth <= MAX_DEPTH, "depth {depth}");
    }
    let frame_bytes = "<tool_response></tool_response>".len();
    let tile = format!("{}|", " ".repeat(128));
    for n in [0, 1, MAX_BYTES - 1, MAX_BYTES, MAX_BYTES + 1] {
        let content = n.saturating_sub(frame_bytes);
        let mut input = tile.repeat(content / tile.len());
        input.push_str(&tile[..content % tile.len()]);
        let result = tokenizer.render_tool_response(&input);
        if n <= MAX_BYTES {
            assert_eq!(result.unwrap().len(), n.max(frame_bytes));
        } else {
            assert!(matches!(
                result,
                Err(nacre_text::Error::Invalid("rendered bytes"))
            ));
        }
    }
}

const PROFILE0_HOLD_CHILD: &str = "NACRE_TEST_PROFILE0_HOLD_CHILD";

fn check_profile0_hold_stderr() {
    // Let the default panic hook write to the child's stderr, outside libtest capture.
    let output = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "pilot_import_reviewed_forms", "--nocapture"])
        .env(PROFILE0_HOLD_CHILD, "1")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{stdout}\n{stderr}");
    assert!(
        output.stderr.is_empty(),
        "hold cases wrote to stderr: {stderr:?}"
    );
    print!("{stdout}");
    println!(
        "Hold cases captured stderr: {stderr:?} ({} bytes)",
        output.stderr.len()
    );
}

fn profile0_failure_holds_record(importer: &Importer, tokenizer: &Tokenizer) {
    let bad = " ".repeat(16_777_216 - 1024);
    let valid = MARKER.repeat(160);
    for chat in [false, true] {
        let header = "[gMASK]<sop><|system|>Reasoning Effort: Max<|user|>";
        let raw = if chat {
            format!(r#"{{"messages":[{{"role":"user","content":"{bad}"}}]}}"#)
        } else {
            bad.clone()
        };
        let rendered = if chat {
            header.to_owned() + &bad
        } else {
            bad.clone()
        };
        let sources = [source("urn:retry-limit", &raw)];
        let parts = [whole(0, &raw)];
        let transform = if chat { CHAT } else { EXTRACT };
        let input = FormInput {
            kind: 5,
            transform,
            sources: &sources,
            parts: &parts,
        };
        let ids = [154822; 160];
        let (document, _) = expected_archive(input, rendered.as_bytes(), &ids);
        let review = FormReview {
            document,
            rendered: rendered.as_bytes(),
            ids: &ids,
            approved_generators: &[],
        };
        let mut allowance = budget();
        let output_before = allowance.output;
        let error = importer
            .import_form(input, review, &mut allowance)
            .unwrap_err();
        assert!(
            matches!(
                error,
                Error::Text(nacre_text::Error::PreTokenizerRetryLimit)
            ),
            "{error:?}"
        );
        assert_eq!(allowance.output, output_before);

        let raw = if chat {
            format!(r#"{{"messages":[{{"role":"user","content":"{valid}"}}]}}"#)
        } else {
            valid.clone()
        };
        let rendered = if chat {
            header.to_owned() + &valid
        } else {
            valid.clone()
        };
        let ids = if chat {
            tokenizer.encode(&rendered).unwrap()
        } else {
            ids.to_vec()
        };
        verify(
            importer,
            FormInput {
                sources: &[source("urn:retry-limit", &raw)],
                parts: &[whole(0, &raw)],
                ..input
            },
            &rendered,
            &ids,
            &[],
        );
        println!(
            "{transform}: {} spaces, error={error:?}, output={}, immediate retry=ok",
            bad.len(),
            output_before - allowance.output
        );
    }
}

fn assert_length_limit(
    importer: &Importer,
    input: FormInput<'_>,
    review: FormReview<'_>,
    length: usize,
    max: usize,
) {
    let result = importer.import_form(input, review, &mut budget());
    assert!(
        matches!(result, Err(Error::Codec(nacre_codec::Error::LengthLimit { length: got, max: limit }))
        if got == length as u64 && limit == max),
        "{result:?}"
    );
}

fn profile0_token_ceiling(importer: &Importer, tokenizer: &Tokenizer) {
    for count in [1_048_575, 1_048_576, 1_048_577] {
        let text = MARKER.repeat(count);
        let ids = vec![154822; count];
        let sources = [source("https://example.invalid/ceiling", &text)];
        let parts = [whole(0, &text)];
        let input = FormInput {
            kind: 6,
            transform: EXTRACT,
            sources: &sources,
            parts: &parts,
        };
        let (document, _) = expected_archive(input, text.as_bytes(), &ids);
        let review = FormReview {
            document,
            rendered: text.as_bytes(),
            ids: &ids,
            approved_generators: &[],
        };
        if count <= 1_048_576 {
            assert_eq!(tokenizer.encode(&text).unwrap(), ids);
            verify(importer, input, &text, &ids, &[]);
        } else {
            assert_length_limit(importer, input, review, count, 1_048_576);
            for result in [
                tokenizer.encode(&text),
                importer
                    .import_form(
                        input,
                        FormReview {
                            ids: &ids[..1_048_576],
                            ..review
                        },
                        &mut budget(),
                    )
                    .map(|_| Vec::new())
                    .map_err(|error| match error {
                        Error::Text(error) => error,
                        other => panic!("unexpected error {other:?}"),
                    }),
            ] {
                assert!(
                    matches!(result, Err(nacre_text::Error::Invalid("token count"))),
                    "{result:?}"
                );
            }
        }
    }
}

fn original_and_rendered_ceilings(importer: &Importer, tokenizer: &Tokenizer) {
    let tail = MARKER.repeat(160);
    let rendered = format!("{tail}a");
    let ids = [vec![154822; 160], vec![64]].concat();
    for length in [0, 1, 2, 16_777_215, 16_777_216, 16_777_217] {
        let original = "a".repeat(length);
        let sources = [source("urn:original", &original), source("urn:tail", &tail)];
        let parts = [
            whole(1, &tail),
            Part {
                source: 0,
                start: 0,
                end: 1,
                join: "",
            },
        ];
        let input = FormInput {
            kind: 0,
            transform: EXTRACT,
            sources: &sources,
            parts: &parts,
        };
        let (document, _) = expected_archive(input, rendered.as_bytes(), &ids);
        let review = FormReview {
            document,
            rendered: rendered.as_bytes(),
            ids: &ids,
            approved_generators: &[],
        };
        match length {
            0 => reject(importer, input, review, "empty form Blob"),
            16_777_217 => assert_length_limit(importer, input, review, length, 16_777_216),
            _ => {
                verify(importer, input, &rendered, &ids, &[]);
            }
        }
    }

    let header = "[gMASK]<sop><|system|>Reasoning Effort: Max<|user|>";
    let tile = " ".repeat(128) + "|";
    for length in [16_777_215, 16_777_216, 16_777_217] {
        let size = length - header.len();
        let content = tile.repeat(size / tile.len()) + &tile[..size % tile.len()];
        let body = format!(r#"{{"messages":[{{"role":"user","content":"{content}"}}]}}"#);
        assert!(body.len() <= 16_777_216);
        let rendered = header.to_owned() + &content;
        assert_eq!(rendered.len(), length);
        let ids = if length <= 16_777_216 {
            let ids = tokenizer.encode(&rendered).unwrap();
            assert_eq!(ids.len(), 390_176);
            ids
        } else {
            vec![154822; 160]
        };
        for chat in [false, true] {
            let input = if chat {
                FormInput {
                    kind: 4,
                    transform: CHAT,
                    sources: &[source("urn:chat", &body)],
                    parts: &[whole(0, &body)],
                }
            } else {
                FormInput {
                    kind: 0,
                    transform: EXTRACT,
                    sources: &[
                        source("urn:header", header),
                        source("urn:content", &content),
                    ],
                    parts: &[whole(0, header), whole(1, &content)],
                }
            };
            if length <= 16_777_216 {
                verify(importer, input, &rendered, &ids, &[]);
            } else {
                let (document, _) = expected_archive(input, tail.as_bytes(), &ids);
                let review = FormReview {
                    document,
                    rendered: tail.as_bytes(),
                    ids: &ids,
                    approved_generators: &[],
                };
                if chat {
                    let result = importer.import_form(input, review, &mut budget());
                    assert!(
                        matches!(result, Err(Error::Invalid("form rendered bytes differ"))),
                        "{result:?}"
                    );
                } else {
                    assert_length_limit(importer, input, review, length, 16_777_216);
                }
            }
        }
    }
}

#[test]
fn pilot_import_reviewed_forms() {
    let directory = PathBuf::from(
        std::env::var_os("NACRE_TEXT_TOKENIZER_DIR")
            .expect("all three pinned profile 0 files are required"),
    );
    let importer = Importer::load(&directory).expect("verify profile 0 for reviewed import");
    let tokenizer = Tokenizer::load(&directory).expect("verify profile 0 for independent replay");
    if std::env::var_os(PROFILE0_HOLD_CHILD).is_some_and(|value| value == "1") {
        profile0_failure_holds_record(&importer, &tokenizer);
        return;
    }
    verbatim(&importer);
    loss_kinds(&importer, &tokenizer);
    ordered_extraction(&directory, &importer, &tokenizer);
    cold_extraction(&importer);
    dialogue(&directory, &importer, &tokenizer);
    evidence_preflight(&importer);
    work_and_reservations(&importer);
    finite_meters(&importer, &tokenizer);
    import_mixed_tool_response(&importer, &tokenizer);
    assistant_array_review_cutoff(&importer);
    import_text_first_tool_responses(&importer, &tokenizer);
    explicit_reasoning_review_cutoff(&importer);
    rejected_render_work(&importer, &tokenizer);
    limits(&importer);
    import_boundaries(&importer, &tokenizer);
    pinned_files(&directory);
    chat_boundaries(&tokenizer);
    check_profile0_hold_stderr();
    profile0_token_ceiling(&importer, &tokenizer);
    original_and_rendered_ceilings(&importer, &tokenizer);
}
