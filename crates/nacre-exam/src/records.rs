//! Bounded NBE records. Cross-object and simulator predicates are checked by staging.

use nacre_codec::{
    BoundedBytes, BoundedString, Decode, Encode, Error, Hash, HashContext, List, Reader, SortedSet,
    h, impl_nbe_struct,
};

use crate::{Graded, Guard, version};

pub const MAX_DOCUMENT_IDS: usize = 2_097_152;
pub const MAX_FAMILIES: u32 = 4_194_304;
pub const MAX_BUCKET_FAMILIES: u32 = 1_048_576;
pub const SHARD_ENTRIES: usize = 1024;

/// The 11 catalog kind numbers, in frontier order.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
#[repr(u8)]
pub enum ObjectKind {
    Blob = 24,
    Source = 25,
    Document = 26,
    Problem = 27,
    Shard = 28,
    Suites = 29,
    Pool = 30,
}

impl ObjectKind {
    pub const fn name(self) -> &'static str {
        match self {
            Self::Blob => "Blob",
            Self::Source => "Source",
            Self::Document => "Document",
            Self::Problem => "Problem",
            Self::Shard => "Shard",
            Self::Suites => "Suites",
            Self::Pool => "Pool",
        }
    }

    pub const fn context(self) -> HashContext {
        match self {
            Self::Blob => HashContext::ExamBlob,
            Self::Source => HashContext::ExamSource,
            Self::Document => HashContext::ExamDocument,
            Self::Problem => HashContext::ExamProblem,
            Self::Shard => HashContext::ExamShard,
            Self::Suites => HashContext::ExamSuites,
            Self::Pool => HashContext::ExamPool,
        }
    }

    pub const fn max_bytes(self) -> usize {
        match self {
            Self::Blob => Blob::MAX_ENCODED_LEN,
            Self::Source => Source::MAX_ENCODED_LEN,
            Self::Document => Document::MAX_ENCODED_LEN,
            Self::Problem => Problem::MAX_ENCODED_LEN,
            Self::Shard => Shard::MAX_ENCODED_LEN,
            Self::Suites => Suites::MAX_ENCODED_LEN,
            Self::Pool => Pool::MAX_ENCODED_LEN,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct ObjectKey {
    pub kind: ObjectKind,
    pub id: Hash,
}

impl ObjectKey {
    pub const fn new(kind: ObjectKind, id: Hash) -> Self {
        Self { kind, id }
    }
    pub fn from_wire(kind: ObjectKind, bytes: &[u8]) -> Self {
        Self::new(kind, h(kind.context(), bytes))
    }
}

// The standalone byte limit is checked by Decode::decode_exact. The list and
// string types also enforce their own wire limits before allocating.
macro_rules! root {
    ($name:ident, $format:expr, $max:expr, {$($field:ident: $ty:ty),+ $(,)?}) => {
        #[derive(Clone, Debug, Eq, PartialEq)]
        pub struct $name { $(pub $field: $ty),+ }
        impl Encode for $name {
            fn encode(&self, out: &mut Vec<u8>) {
                ($format as u16).encode(out);
                $(self.$field.encode(out);)+
            }
        }
        impl Decode for $name {
            const MIN_ENCODED_LEN: usize = 2 $(+ <$ty as Decode>::MIN_ENCODED_LEN)+;
            const MAX_ENCODED_LEN: usize = $max;
            fn decode(reader: &mut Reader<'_>) -> Result<Self, Error> {
                version(reader, $format)?;
                Ok(Self { $($field: <$ty>::decode(reader)?),+ })
            }
        }
    };
}

pub(crate) const BLOB_DATA_BYTES: usize = 16_777_216;
pub(crate) const BLOB_VERSION: u16 = 1;
root!(Blob, BLOB_VERSION, 16_777_222, {data: BoundedBytes<BLOB_DATA_BYTES>});
root!(Source, 1, 16_384, {
    corpus: BoundedString<128>,
    uri: BoundedString<2048>,
    revision: BoundedString<256>,
    license: BoundedString<64>,
    license_uri: BoundedString<2048>,
    notices: Hash,
    provenance: Hash,
    original: Hash,
    transform: BoundedString<4096>,
});
root!(Document, 1, 16_777_216, {
    sources: SortedSet<Hash, 4096>,
    rendered: Hash,
    tokens: List<u32, MAX_DOCUMENT_IDS>,
});

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Body {
    Loss(Hash),
    Graded(Graded),
    Guard(Guard),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Problem {
    pub family: Hash,
    pub sources: SortedSet<Hash, 4096>,
    pub kind: u8,
    pub body: Body,
}

impl Encode for Problem {
    fn encode(&self, out: &mut Vec<u8>) {
        2u16.encode(out);
        self.family.encode(out);
        self.sources.encode(out);
        self.kind.encode(out);
        match &self.body {
            Body::Loss(document) => document.encode(out),
            Body::Graded(graded) => graded.encode(out),
            Body::Guard(guard) => guard.encode(out),
        }
    }
}

impl Decode for Problem {
    const MIN_ENCODED_LEN: usize = 36;
    const MAX_ENCODED_LEN: usize = 1_048_576;
    fn decode(reader: &mut Reader<'_>) -> Result<Self, Error> {
        version(reader, 2)?;
        let family = Hash::decode(reader)?;
        let sources = SortedSet::decode(reader)?;
        let kind = u8::decode(reader)?;
        let body = match kind {
            0..=6 => Body::Loss(Hash::decode(reader)?),
            7..=16 => Body::Graded(Graded::decode(reader)?),
            17..=24 => Body::Guard(Guard::decode_for_kind(reader, kind)?),
            _ => return Err(Error::InvalidValue("Problem kind")),
        };
        Ok(Self {
            family,
            sources,
            kind,
            body,
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Entry {
    pub family: Hash,
    pub problem: Hash,
}
impl_nbe_struct!(Entry {
    family: Hash,
    problem: Hash
});

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Shard {
    pub kind: u8,
    pub entries: List<Entry, SHARD_ENTRIES>,
}

impl Encode for Shard {
    fn encode(&self, out: &mut Vec<u8>) {
        2u16.encode(out);
        self.kind.encode(out);
        self.entries.encode(out);
    }
}

impl Decode for Shard {
    const MIN_ENCODED_LEN: usize = 4;
    const MAX_ENCODED_LEN: usize = 65_541;

    fn decode(reader: &mut Reader<'_>) -> Result<Self, Error> {
        version(reader, 2)?;
        let kind = u8::decode(reader)?;
        if kind >= 25 {
            return Err(Error::InvalidValue("Shard kind"));
        }
        Ok(Self {
            kind,
            entries: List::decode(reader)?,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Bucket {
    pub kind: u8,
    pub count: u32,
    pub shards: List<Hash, 1024>,
}
impl_nbe_struct!(Bucket {kind: u8, count: u32, shards: List<Hash, 1024>});

root!(Suites, 2, 1_048_576, {buckets: List<Bucket, 18>});
root!(Pool, 2, 1_048_576, {
    tokenizer: u8, policy: u16, loss: List<Bucket, 7>, suites: Hash,
});

/// The stored membership of a safety pool, with the fixed generator selector.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SafetyPool {
    pub loss: List<Bucket, 7>,
    pub suites: Hash,
}

impl Encode for SafetyPool {
    fn encode(&self, out: &mut Vec<u8>) {
        4u16.encode(out);
        0u8.encode(out);
        2u16.encode(out);
        self.loss.encode(out);
        self.suites.encode(out);
        nacre_codec::exam::encode_safety_selector(out);
    }
}

impl Decode for SafetyPool {
    const MIN_ENCODED_LEN: usize = Pool::MIN_ENCODED_LEN + 3;
    const MAX_ENCODED_LEN: usize = Pool::MAX_ENCODED_LEN;

    fn decode(reader: &mut Reader<'_>) -> Result<Self, Error> {
        version(reader, 4)?;
        if u8::decode(reader)? != 0 || u16::decode(reader)? != 2 {
            return Err(Error::InvalidValue("safety Pool tokenizer or policy"));
        }
        let loss = List::decode(reader)?;
        let suites = Hash::decode(reader)?;
        nacre_codec::exam::decode_safety_selector(reader)?;
        Ok(Self { loss, suites })
    }
}

impl Pool {
    /// Read Pool 3 only when the caller supplies the authenticated roster.
    pub(crate) fn decode_policy1(
        raw: &[u8],
        registry: &nacre_rules::outcome::Registry,
    ) -> Result<Self, Error> {
        if raw.len() > Self::MAX_ENCODED_LEN {
            return Err(Error::LengthLimit {
                length: raw.len() as u64,
                max: Self::MAX_ENCODED_LEN,
            });
        }
        let mut reader = Reader::new(raw);
        version(&mut reader, 3)?;
        let pool = Self {
            tokenizer: u8::decode(&mut reader)?,
            policy: u16::decode(&mut reader)?,
            loss: List::decode(&mut reader)?,
            suites: Hash::decode(&mut reader)?,
        };
        registry.check_generator_one_classes()?;
        nacre_rules::outcome::Registry::decode_extension(reader.remaining_bytes(), registry)?;
        Ok(pool)
    }
}
