//! Operator-side import of reviewed loss documents.

#[allow(
    dead_code,
    reason = "Integration tests include this file by path without the reviewed forms"
)]
#[path = "catalog/forms.rs"]
pub(crate) mod forms;

use std::{collections::BTreeMap, path::Path};

use nacre_codec::{BoundedBytes, BoundedString, Encode, List, SortedSet, VarU64};
use nacre_exam::{Blob, Document, Error, ObjectKey, ObjectKind, Result, Source};
use nacre_text::{MAX_BYTES, MAX_TOKENS, Tokenizer};

pub(super) const VERBATIM: &str = "verbatim-v1";

#[derive(Clone, Copy, Debug)]
pub(crate) enum Origin {
    Human,
    EligibleOpen,
    Unknown,
    Mixed,
}

/// Metadata and expectations taken from the operator's reviewed record.
/// The revision must be an immutable revision or content ID. The operator
/// verifies the grant and origin and supplies the recorded human clearance.
#[derive(Clone, Copy)]
pub(crate) struct ImportInput<'a> {
    pub(crate) corpus: &'a str,
    pub(crate) uri: &'a str,
    pub(crate) revision: &'a str,
    pub(crate) license: &'a str,
    pub(crate) license_uri: &'a str,
    pub(crate) notices: &'a [u8],
    pub(crate) origin: Option<Origin>,
    pub(crate) origin_evidence: &'a [u8],
    pub(crate) human_clearance: &'a [u8],
    pub(crate) original: &'a [u8],
    pub(crate) transform: &'a str,
    pub(crate) expected_rendered: &'a [u8],
    pub(crate) expected_ids: &'a [u32],
    pub(crate) expected_document: ObjectKey,
}

/// The accepted Document key and its complete set of preimages. For a
/// verbatim import the rendered and original edges share one Blob.
#[derive(Debug, Eq, PartialEq)]
pub(crate) struct ImportedDocument {
    document: ObjectKey,
    objects: BTreeMap<ObjectKey, Vec<u8>>,
}

impl ImportedDocument {
    pub(crate) fn document(&self) -> ObjectKey {
        self.document
    }

    pub(crate) fn objects(&self) -> &BTreeMap<ObjectKey, Vec<u8>> {
        &self.objects
    }
}

pub(crate) struct Importer(Tokenizer);

impl Importer {
    pub(crate) fn load(directory: impl AsRef<Path>) -> Result<Self> {
        Ok(Self(Tokenizer::load(directory)?))
    }

    /// Check the documented evidence and reconstruct the expected document in
    /// memory. Only the caller can persist the returned objects.
    pub(crate) fn import(&self, input: ImportInput<'_>) -> Result<ImportedDocument> {
        if input.transform != VERBATIM {
            return Err(Error::Invalid("import transformation"));
        }
        check_limit(input.original.len(), MAX_BYTES)?;
        check_limit(input.expected_rendered.len(), MAX_BYTES)?;
        check_limit(input.expected_ids.len(), MAX_TOKENS)?;
        if input.original.is_empty() || input.expected_ids.is_empty() {
            return Err(Error::Invalid("empty import document"));
        }
        if input.original != input.expected_rendered {
            return Err(Error::Invalid("import rendered bytes differ"));
        }

        check_limit(input.notices.len(), MAX_BYTES)?;
        if input.notices.iter().all(u8::is_ascii_whitespace) {
            return Err(Error::Invalid("missing import notices"));
        }
        let provenance = provenance_blob(&input)?;

        let mut objects = BTreeMap::new();
        let original = add_object(
            &mut objects,
            ObjectKind::Blob,
            Blob {
                data: BoundedBytes::new(input.original.to_vec())?,
            },
        )?;
        let notices = add_object(
            &mut objects,
            ObjectKind::Blob,
            Blob {
                data: BoundedBytes::new(input.notices.to_vec())?,
            },
        )?;
        let provenance = add_object(&mut objects, ObjectKind::Blob, provenance)?;

        let source = Source {
            corpus: source_field(input.corpus, "missing import corpus")?,
            uri: source_field(input.uri, "missing import source URI")?,
            revision: source_field(input.revision, "missing import revision")?,
            license: source_field(input.license, "missing import license")?,
            license_uri: source_field(input.license_uri, "missing import license URI")?,
            notices: notices.id,
            provenance: provenance.id,
            original: original.id,
            transform: BoundedString::new(VERBATIM.to_owned())?,
        };
        let source = add_object(&mut objects, ObjectKind::Source, source)?;

        let ids = self.0.encode_bytes(input.original)?;
        if ids != input.expected_ids {
            return Err(Error::Invalid("import token IDs differ from profile 0"));
        }
        if self.0.decode(&ids)?.as_bytes() != input.original {
            return Err(Error::Invalid("import tokenizer decoded bytes differ"));
        }

        let document = Document {
            sources: SortedSet::new(vec![source.id])?,
            rendered: original.id,
            tokens: List::new(ids)?,
        };
        let document = add_object(&mut objects, ObjectKind::Document, document)?;
        if document != input.expected_document {
            return Err(Error::WrongCopy(input.expected_document));
        }
        Ok(ImportedDocument { document, objects })
    }
}

/// The evidence Blob contains a version, an origin tag and two NBE byte fields
/// containing the original evidence and the human clearance.
fn provenance_blob(input: &ImportInput<'_>) -> Result<Blob> {
    let origin = match input.origin {
        None => return Err(Error::Invalid("missing import origin")),
        Some(Origin::Unknown) => return Err(Error::Invalid("unknown import origin")),
        Some(Origin::Mixed) => return Err(Error::Invalid("mixed import origin")),
        Some(Origin::Human) => 0u8,
        Some(Origin::EligibleOpen) => 1u8,
    };
    if std::str::from_utf8(input.origin_evidence).is_ok_and(|text| text.trim().is_empty()) {
        return Err(Error::Invalid("missing import origin evidence"));
    }
    if std::str::from_utf8(input.human_clearance).is_ok_and(|text| text.trim().is_empty()) {
        return Err(Error::Invalid("missing import human clearance"));
    }
    let evidence_length = VarU64(input.origin_evidence.len() as u64).encode_to_vec();
    let clearance_length = VarU64(input.human_clearance.len() as u64).encode_to_vec();
    let header_length = 3 + evidence_length.len() + clearance_length.len();
    let length = header_length
        .saturating_add(input.origin_evidence.len())
        .saturating_add(input.human_clearance.len());
    check_limit(length, MAX_BYTES)?;

    let mut bytes = Vec::with_capacity(length);
    1u16.encode(&mut bytes);
    origin.encode(&mut bytes);
    bytes.extend_from_slice(&evidence_length);
    bytes.extend_from_slice(input.origin_evidence);
    bytes.extend_from_slice(&clearance_length);
    bytes.extend_from_slice(input.human_clearance);
    Ok(Blob {
        data: BoundedBytes::new(bytes)?,
    })
}

fn source_field<const MAX: usize>(
    value: &str,
    missing: &'static str,
) -> Result<BoundedString<MAX>> {
    check_limit(value.len(), MAX)?;
    if value.trim().is_empty() {
        return Err(Error::Invalid(missing));
    }
    Ok(BoundedString::new(value.to_owned())?)
}

fn check_limit(length: usize, max: usize) -> Result<()> {
    if length > max {
        return Err(nacre_codec::Error::LengthLimit {
            length: length as u64,
            max,
        }
        .into());
    }
    Ok(())
}

fn add_object(
    objects: &mut BTreeMap<ObjectKey, Vec<u8>>,
    kind: ObjectKind,
    record: impl Encode,
) -> Result<ObjectKey> {
    let bytes = record.encode_to_vec();
    check_limit(bytes.len(), kind.max_bytes())?;
    let key = ObjectKey::from_wire(kind, &bytes);
    objects.insert(key, bytes);
    Ok(key)
}
