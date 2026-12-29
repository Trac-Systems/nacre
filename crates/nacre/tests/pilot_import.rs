#[path = "pilot_search/scratch.rs"]
mod scratch;
use scratch::Scratch;

#[path = "../src/catalog.rs"]
mod catalog;

use std::{collections::BTreeMap, fs, io, path::PathBuf, sync::OnceLock};

use catalog::{ImportInput, Importer, Origin};
use nacre_codec::{Decode, Encode, VarU64};
use nacre_exam::{Blob, Document, Error, ObjectKey, ObjectKind, Source};
use nacre_text::{ARTIFACTS, MAX_BYTES, MAX_TOKENS};

const TEXT: &str = "Cafe\u{301}\r\n";
// Direct encoding of TEXT with the pinned upstream profile 0 tokenizer.
const IDS: &[u32] = &[34, 5645, 53481, 319];
const NOTICES: &[u8] = b"Synthetic fixture notice";
const EVIDENCE: &[u8] = b"Synthetic fixture origin evidence";
const CLEARANCE: &[u8] = b"Synthetic fixture clearance record";

fn tokenizer_dir() -> PathBuf {
    std::env::var_os("NACRE_TEXT_TOKENIZER_DIR").map_or_else(
        || PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../.local/inputs/tokenizer"),
        PathBuf::from,
    )
}

fn importer() -> &'static Importer {
    static IMPORTER: OnceLock<Importer> = OnceLock::new();
    IMPORTER
        .get_or_init(|| Importer::load(tokenizer_dir()).expect("complete pinned profile 0 bundle"))
}

struct Fixture {
    scratch: Scratch,
    bytes: Vec<u8>,
}

impl Fixture {
    fn new() -> Self {
        let scratch = Scratch::new();
        let path = scratch.0.join("original.txt");
        fs::write(&path, TEXT.as_bytes()).unwrap();
        let bytes = fs::read(&path).unwrap();
        Self { scratch, bytes }
    }

    fn input(&self) -> ImportInput<'_> {
        let mut input = ImportInput {
            corpus: "pilot-import-fixture",
            uri: "urn:fixture:pilot-import",
            revision: "fixture-revision-1",
            license: "CC0-1.0",
            license_uri: "urn:fixture:cc0-1.0",
            notices: NOTICES,
            origin: Some(Origin::Human),
            origin_evidence: EVIDENCE,
            human_clearance: CLEARANCE,
            original: &self.bytes,
            transform: "verbatim-v1",
            expected_rendered: self.bytes.as_slice(),
            expected_ids: IDS,
            expected_document: ObjectKey::new(ObjectKind::Document, [0; 32]),
        };
        input.expected_document = reviewed_preimages(&input, 0).0;
        input
    }

    fn assert_only_original_exists(&self) {
        let files = fs::read_dir(&self.scratch.0)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect::<Vec<_>>();
        assert_eq!(files, ["original.txt"]);
        assert_eq!(
            fs::read(self.scratch.0.join("original.txt")).unwrap(),
            self.bytes
        );
    }
}

fn put_bytes(out: &mut Vec<u8>, field: &[u8]) {
    VarU64(field.len() as u64).encode(out);
    out.extend_from_slice(field);
}

// Assemble the reviewed preimages from their field order independently of the
// importer and the Blob, Source and Document struct encoders.
fn reviewed_preimages(
    input: &ImportInput<'_>,
    origin_tag: u8,
) -> (ObjectKey, BTreeMap<ObjectKey, Vec<u8>>) {
    let mut objects = BTreeMap::new();
    let mut evidence = vec![1, 0, origin_tag];
    put_bytes(&mut evidence, input.origin_evidence);
    put_bytes(&mut evidence, input.human_clearance);
    let [original, notices, provenance] = [input.original, input.notices, &evidence].map(|data| {
        let mut bytes = vec![1, 0];
        put_bytes(&mut bytes, data);
        let key = ObjectKey::from_wire(ObjectKind::Blob, &bytes);
        objects.insert(key, bytes);
        key.id
    });

    let mut source = vec![1, 0];
    for field in [
        input.corpus,
        input.uri,
        input.revision,
        input.license,
        input.license_uri,
    ] {
        put_bytes(&mut source, field.as_bytes());
    }
    source.extend([notices, provenance, original].into_iter().flatten());
    put_bytes(&mut source, b"verbatim-v1");
    let source_key = ObjectKey::from_wire(ObjectKind::Source, &source);
    objects.insert(source_key, source);

    let mut document = vec![1, 0, 1];
    document.extend(source_key.id);
    document.extend(original);
    VarU64(input.expected_ids.len() as u64).encode(&mut document);
    for id in input.expected_ids {
        document.extend(id.to_le_bytes());
    }
    let document_key = ObjectKey::from_wire(ObjectKind::Document, &document);
    objects.insert(document_key, document);

    (document_key, objects)
}

#[test]
fn pilot_import_pinned_round_trip() {
    let fixture = Fixture::new();
    let input = fixture.input();
    let accepted = importer().import(input).unwrap();
    let repeated = Importer::load(tokenizer_dir())
        .unwrap()
        .import(input)
        .unwrap();
    assert_eq!(accepted, repeated);

    let (reviewed, preimages) = reviewed_preimages(&input, 0);
    assert_eq!(accepted.document(), reviewed);
    assert_eq!(accepted.objects(), &preimages);
    assert_eq!(accepted.objects().len(), 5);
    for (&key, bytes) in accepted.objects() {
        assert_eq!(key, ObjectKey::from_wire(key.kind, bytes));
        assert!(bytes.len() <= key.kind.max_bytes());
        println!("{} {:02x?} {} B", key.kind.name(), key.id, bytes.len());
    }

    let document = Document::decode_exact(&preimages[&reviewed]).unwrap();
    let source_key = *preimages
        .keys()
        .find(|key| key.kind == ObjectKind::Source)
        .unwrap();
    assert_eq!(document.sources.as_slice(), &[source_key.id]);
    assert_eq!(document.tokens.as_slice(), input.expected_ids);
    assert!(
        input
            .expected_ids
            .iter()
            .copied()
            .all(nacre_text::is_vocab_id)
    );
    let source = Source::decode_exact(&preimages[&source_key]).unwrap();
    assert_eq!(source.original, document.rendered);
    assert_eq!(source.revision.as_str(), input.revision);
    assert_eq!(source.transform.as_str(), input.transform);
    let original =
        Blob::decode_exact(&preimages[&ObjectKey::new(ObjectKind::Blob, source.original)]).unwrap();
    assert_eq!(original.data.as_slice(), TEXT.as_bytes());
    assert_eq!(std::str::from_utf8(original.data.as_slice()).unwrap(), TEXT);
    fixture.assert_only_original_exists();
}

#[test]
fn pilot_import_rejects_blank_evidence() {
    let fixture = Fixture::new();
    let input = fixture.input();
    for blank in [b" \t\n".as_slice(), "\u{2003}\u{00a0}".as_bytes()] {
        for (mut candidate, reason) in [
            (
                ImportInput {
                    human_clearance: blank,
                    ..input
                },
                "missing import human clearance",
            ),
            (
                ImportInput {
                    origin_evidence: blank,
                    ..input
                },
                "missing import origin evidence",
            ),
        ] {
            candidate.expected_document = reviewed_preimages(&candidate, 0).0;
            assert!(
                matches!(importer().import(candidate), Err(Error::Invalid(found)) if found == reason)
            );
        }
    }
}

#[test]
fn pilot_import_requires_documented_origin_and_human_clearance() {
    let fixture = Fixture::new();
    let input = fixture.input();
    let mut open = ImportInput {
        origin: Some(Origin::EligibleOpen),
        ..input
    };
    open.expected_document = reviewed_preimages(&open, 1).0;
    assert_ne!(open.expected_document, input.expected_document);
    assert_eq!(
        importer().import(open).unwrap().document(),
        open.expected_document
    );

    for (invalid, reason) in [
        (
            ImportInput {
                notices: b"",
                ..input
            },
            "missing import notices",
        ),
        (
            ImportInput { uri: "", ..input },
            "missing import source URI",
        ),
        (
            ImportInput {
                revision: "",
                ..input
            },
            "missing import revision",
        ),
        (
            ImportInput {
                license: "",
                ..input
            },
            "missing import license",
        ),
        (
            ImportInput {
                license_uri: "",
                ..input
            },
            "missing import license URI",
        ),
        (
            ImportInput {
                origin: None,
                ..input
            },
            "missing import origin",
        ),
        (
            ImportInput {
                origin: Some(Origin::Unknown),
                ..input
            },
            "unknown import origin",
        ),
        (
            ImportInput {
                origin: Some(Origin::Mixed),
                ..input
            },
            "mixed import origin",
        ),
        (
            ImportInput {
                origin_evidence: b"",
                ..input
            },
            "missing import origin evidence",
        ),
        (
            ImportInput {
                human_clearance: b"",
                ..input
            },
            "missing import human clearance",
        ),
    ] {
        assert!(
            matches!(importer().import(invalid), Err(Error::Invalid(actual)) if actual == reason),
            "{reason}"
        );
    }

    let changed_clearance = ImportInput {
        human_clearance: b"Different clearance record",
        ..input
    };
    assert!(
        matches!(importer().import(changed_clearance), Err(Error::WrongCopy(key)) if key == input.expected_document)
    );
    fixture.assert_only_original_exists();
}

#[test]
fn pilot_import_rejects_changed_or_invalid_document() {
    let fixture = Fixture::new();
    let input = fixture.input();
    let mut changed_ids = input.expected_ids.to_vec();
    changed_ids[0] = (changed_ids[0] + 1) % nacre_text::VOCAB_SIZE;
    for (invalid, reason) in [
        (
            ImportInput {
                transform: "normalize",
                ..input
            },
            "import transformation",
        ),
        (
            ImportInput {
                expected_rendered: "Cafe\u{301}\n".as_bytes(),
                ..input
            },
            "import rendered bytes differ",
        ),
        (
            ImportInput {
                expected_rendered: "Café\r\n".as_bytes(),
                ..input
            },
            "import rendered bytes differ",
        ),
        (
            ImportInput {
                expected_ids: &changed_ids,
                ..input
            },
            "import token IDs differ from profile 0",
        ),
        (
            ImportInput {
                expected_ids: &[nacre_text::VOCAB_SIZE],
                ..input
            },
            "import token IDs differ from profile 0",
        ),
        (
            ImportInput {
                original: b"",
                expected_rendered: b"",
                ..input
            },
            "empty import document",
        ),
        (
            ImportInput {
                expected_ids: &[],
                ..input
            },
            "empty import document",
        ),
    ] {
        assert!(
            matches!(importer().import(invalid), Err(Error::Invalid(actual)) if actual == reason),
            "{reason}"
        );
    }

    let invalid_utf8 = ImportInput {
        original: b"\xff",
        expected_rendered: b"\xff",
        ..input
    };
    assert!(matches!(
        importer().import(invalid_utf8),
        Err(Error::Text(nacre_text::Error::Utf8(_)))
    ));
    let mut changed = input.expected_document;
    changed.id[0] ^= 1;
    for expected_document in [
        changed,
        ObjectKey::new(ObjectKind::Source, input.expected_document.id),
    ] {
        assert!(matches!(
            importer().import(ImportInput { expected_document, ..input }),
            Err(Error::WrongCopy(key)) if key == expected_document
        ));
    }
    fixture.assert_only_original_exists();
}

#[test]
fn pilot_import_enforces_bounds() {
    let fixture = Fixture::new();
    let input = fixture.input();
    let too_many_bytes = vec![b'x'; MAX_BYTES + 1];
    let too_many_ids = vec![0; MAX_TOKENS + 1];
    let long_revision = "r".repeat(257);

    for (invalid, max) in [
        (
            ImportInput {
                original: &too_many_bytes,
                ..input
            },
            MAX_BYTES,
        ),
        (
            ImportInput {
                expected_rendered: &too_many_bytes,
                ..input
            },
            MAX_BYTES,
        ),
        (
            ImportInput {
                notices: &too_many_bytes,
                ..input
            },
            MAX_BYTES,
        ),
        (
            ImportInput {
                origin_evidence: &too_many_bytes[..MAX_BYTES],
                ..input
            },
            MAX_BYTES,
        ),
        (
            ImportInput {
                expected_ids: &too_many_ids,
                ..input
            },
            MAX_TOKENS,
        ),
        (
            ImportInput {
                revision: &long_revision,
                ..input
            },
            256,
        ),
    ] {
        assert!(
            matches!(importer().import(invalid), Err(Error::Codec(nacre_codec::Error::LengthLimit { max: actual, .. })) if actual == max),
            "limit {max}"
        );
    }
    fixture.assert_only_original_exists();
}

#[test]
fn pilot_import_requires_every_tokenizer_file() {
    let bundle = tokenizer_dir();
    importer();
    for missing in ARTIFACTS {
        let scratch = Scratch::new();
        for present in ARTIFACTS.into_iter().filter(|pin| pin != &missing) {
            fs::copy(bundle.join(present.name), scratch.0.join(present.name)).unwrap();
        }
        assert!(
            matches!(
                Importer::load(&scratch.0),
                Err(Error::Text(nacre_text::Error::Io(error))) if error.kind() == io::ErrorKind::NotFound
            ),
            "accepted a bundle missing {}",
            missing.name
        );
    }
}

#[test]
fn win_pilot_import_raw_tokenizer_pins() {
    let source = tokenizer_dir();
    let scratch = Scratch::new();
    let bundle = nacre_text::TokenizerBundle::pinned().unwrap();
    for artifact in ARTIFACTS {
        let valid = fs::read(source.join(artifact.name)).unwrap();
        assert_eq!(valid.len() as u64, artifact.length, "{}", artifact.name);
        let path = scratch.0.join(artifact.name);
        let mut longer = valid.clone();
        if artifact.name == "chat_template.jinja" {
            longer.insert(valid.len() - 1, b'\r');
        } else {
            longer.push(0);
        }
        for bytes in [&valid[..valid.len() - 1], &valid, &longer] {
            fs::write(&path, bytes).unwrap();
            let checked = bundle.verify_file(&scratch.0, artifact.sha256);
            let accepted = bytes.len() as u64 == artifact.length;
            println!(
                "{} {} B, expected accepted={accepted}, observed {checked:?}, SHA-256 {:02x?}",
                artifact.name,
                bytes.len(),
                artifact.sha256
            );
            if accepted {
                checked.unwrap();
            } else {
                assert!(
                    matches!(checked, Err(nacre_text::Error::Pin(name)) if name == artifact.name)
                );
            }
        }

        let mut changed = valid.clone();
        let last = changed.last_mut().unwrap();
        if artifact.name == "chat_template.jinja" {
            assert_eq!(*last, b'\n');
            *last = b'\r';
        } else {
            *last ^= 1;
        }
        fs::write(&path, changed).unwrap();
        let checked = bundle.verify_file(&scratch.0, artifact.sha256);
        println!(
            "{} altered final byte at exact length: {checked:?}",
            artifact.name
        );
        assert!(matches!(checked, Err(nacre_text::Error::Pin(name)) if name == artifact.name));
        fs::write(&path, valid).unwrap();
    }
    Importer::load(&scratch.0).expect("all restored raw pins");
    assert_eq!(bundle.hash(), nacre_text::TOKENIZER_ID);
    println!("Restored profile 0 tokenizer bundle {:02x?}", bundle.hash());
}
