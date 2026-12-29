use std::fmt;

/// Invalid NBE or failure to allocate storage for a decoded value.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Error {
    UnexpectedEof { needed: usize, remaining: usize },
    TrailingBytes(usize),
    LengthLimit { length: u64, max: usize },
    LengthOverflow,
    AllocationFailed,
    NonMinimalVarint,
    VarintOverflow,
    InvalidBool(u8),
    InvalidOptionTag(u8),
    UnknownEnumTag(u8),
    InvalidUtf8,
    InvalidValue(&'static str),
    NonNfcString,
    NonIncreasingSet,
    UnsupportedVersion { expected: u16, actual: u16 },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnexpectedEof { needed, remaining } => {
                write!(f, "need {needed} bytes, only {remaining} remain")
            }
            Self::TrailingBytes(count) => write!(f, "{count} trailing bytes"),
            Self::LengthLimit { length, max } => write!(f, "length {length} exceeds {max}"),
            Self::LengthOverflow => f.write_str("encoded length overflows usize"),
            Self::AllocationFailed => f.write_str("cannot allocate decoded value"),
            Self::NonMinimalVarint => f.write_str("non-minimal varint"),
            Self::VarintOverflow => f.write_str("varint exceeds u64 or ten bytes"),
            Self::InvalidBool(tag) => write!(f, "invalid bool value {tag}"),
            Self::InvalidOptionTag(tag) => write!(f, "invalid option tag {tag}"),
            Self::UnknownEnumTag(tag) => write!(f, "unknown enum tag {tag}"),
            Self::InvalidUtf8 => f.write_str("invalid UTF-8"),
            Self::InvalidValue(field) => write!(f, "invalid value for {field}"),
            Self::NonNfcString => f.write_str("string is not in NFC"),
            Self::NonIncreasingSet => f.write_str("set encodings are not strictly increasing"),
            Self::UnsupportedVersion { expected, actual } => {
                write!(f, "expected format version {expected}, found {actual}")
            }
        }
    }
}

impl std::error::Error for Error {}

/// A reader over an already bounded slice of input.
#[derive(Debug)]
pub struct Reader<'a> {
    remaining: &'a [u8],
}

impl<'a> Reader<'a> {
    pub fn new(bytes: &'a [u8]) -> Self {
        Self { remaining: bytes }
    }

    pub fn remaining(&self) -> usize {
        self.remaining.len()
    }

    pub fn remaining_bytes(&self) -> &'a [u8] {
        self.remaining
    }

    pub fn require(&self, count: usize) -> Result<(), Error> {
        if count > self.remaining() {
            return Err(Error::UnexpectedEof {
                needed: count,
                remaining: self.remaining(),
            });
        }
        Ok(())
    }

    /// Borrow exactly count bytes and advance. Failure leaves the reader unchanged.
    pub fn take(&mut self, count: usize) -> Result<&'a [u8], Error> {
        self.require(count)?;
        let (bytes, rest) = self.remaining.split_at(count);
        self.remaining = rest;
        Ok(bytes)
    }
}

/// Append the canonical NBE representation of a valid value.
pub trait Encode {
    fn encode(&self, out: &mut Vec<u8>);

    fn encode_to_vec(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.encode(&mut out);
        out
    }
}

impl<T: Encode + ?Sized> Encode for &T {
    fn encode(&self, out: &mut Vec<u8>) {
        T::encode(*self, out);
    }
}

/// Decode one value from a reader, rejecting non-canonical representations.
pub trait Decode: Sized {
    /// Lower bound on the number of bytes consumed by a successful decode.
    ///
    /// Used to check collection counts before allocating. A custom type with
    /// unknown minimum may use zero. Its decoder must still check its own limits
    /// and consume only bytes belonging to that value.
    const MIN_ENCODED_LEN: usize;

    /// Optional maximum standalone wire length. Embedded decoders must
    /// enforce their own consumption limits because subsequent values may
    /// share the same reader.
    const MAX_ENCODED_LEN: usize = usize::MAX;

    fn decode(reader: &mut Reader<'_>) -> Result<Self, Error>;

    fn decode_exact(bytes: &[u8]) -> Result<Self, Error> {
        decode_exact(bytes)
    }
}

/// Decode a complete value, rejecting any bytes left over.
pub fn decode_exact<T: Decode>(bytes: &[u8]) -> Result<T, Error> {
    if bytes.len() > T::MAX_ENCODED_LEN {
        return Err(Error::LengthLimit {
            length: bytes.len() as u64,
            max: T::MAX_ENCODED_LEN,
        });
    }
    let mut reader = Reader::new(bytes);
    let value = T::decode(&mut reader)?;
    if reader.remaining() != 0 {
        return Err(Error::TrailingBytes(reader.remaining()));
    }
    Ok(value)
}

macro_rules! fixed_int {
    ($($ty:ty),+ $(,)?) => {
        $(
            impl Encode for $ty {
                fn encode(&self, out: &mut Vec<u8>) {
                    out.extend_from_slice(&self.to_le_bytes());
                }
            }

            impl Decode for $ty {
                const MIN_ENCODED_LEN: usize = size_of::<Self>();

                fn decode(reader: &mut Reader<'_>) -> Result<Self, Error> {
                    Ok(Self::from_le_bytes(<[u8; size_of::<Self>()]>::decode(reader)?))
                }
            }
        )+
    };
}

fixed_int!(u8, u16, u32, u64, u128, i8, i16, i32, i64);

impl<const N: usize> Encode for [u8; N] {
    fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(self);
    }
}

impl<const N: usize> Decode for [u8; N] {
    const MIN_ENCODED_LEN: usize = N;

    fn decode(reader: &mut Reader<'_>) -> Result<Self, Error> {
        let bytes = reader.take(N)?;
        // take has already checked the exact width.
        let mut value = [0; N];
        value.copy_from_slice(bytes);
        Ok(value)
    }
}

impl Encode for bool {
    fn encode(&self, out: &mut Vec<u8>) {
        u8::from(*self).encode(out);
    }
}

impl Decode for bool {
    const MIN_ENCODED_LEN: usize = 1;

    fn decode(reader: &mut Reader<'_>) -> Result<Self, Error> {
        match u8::decode(reader)? {
            0 => Ok(false),
            1 => Ok(true),
            tag => Err(Error::InvalidBool(tag)),
        }
    }
}

impl<T: Encode> Encode for Option<T> {
    fn encode(&self, out: &mut Vec<u8>) {
        match self {
            None => 0u8.encode(out),
            Some(value) => {
                1u8.encode(out);
                value.encode(out);
            }
        }
    }
}

impl<T: Decode> Decode for Option<T> {
    const MIN_ENCODED_LEN: usize = 1;

    fn decode(reader: &mut Reader<'_>) -> Result<Self, Error> {
        match u8::decode(reader)? {
            0 => Ok(None),
            1 => Ok(Some(T::decode(reader)?)),
            tag => Err(Error::InvalidOptionTag(tag)),
        }
    }
}

/// Unsigned LEB128, using the shortest representation of a u64.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct VarU64(pub u64);

impl Encode for VarU64 {
    fn encode(&self, out: &mut Vec<u8>) {
        let mut value = self.0;
        while value >= 0x80 {
            out.push((value as u8 & 0x7f) | 0x80);
            value >>= 7;
        }
        out.push(value as u8);
    }
}

impl Decode for VarU64 {
    const MIN_ENCODED_LEN: usize = 1;

    fn decode(reader: &mut Reader<'_>) -> Result<Self, Error> {
        let mut value = 0u64;
        for index in 0..10 {
            let byte = u8::decode(reader)?;
            // Only bit 63 can be set in the tenth byte, which must terminate.
            if index == 9 && byte > 1 {
                return Err(Error::VarintOverflow);
            }
            let payload = byte & 0x7f;
            value |= u64::from(payload) << (7 * index);
            if byte & 0x80 == 0 {
                if index != 0 && payload == 0 {
                    return Err(Error::NonMinimalVarint);
                }
                return Ok(Self(value));
            }
        }
        Err(Error::VarintOverflow)
    }
}

/// A top-level NBE object with its expected little-endian u16 version prefix.
///
/// The wrapped value encodes the fields after the version.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Versioned<T, const VERSION: u16>(pub T);

impl<T: Encode, const VERSION: u16> Encode for Versioned<T, VERSION> {
    fn encode(&self, out: &mut Vec<u8>) {
        VERSION.encode(out);
        self.0.encode(out);
    }
}

impl<T: Decode, const VERSION: u16> Decode for Versioned<T, VERSION> {
    const MIN_ENCODED_LEN: usize = 2usize.saturating_add(T::MIN_ENCODED_LEN);

    fn decode(reader: &mut Reader<'_>) -> Result<Self, Error> {
        let actual = u16::decode(reader)?;
        if actual != VERSION {
            return Err(Error::UnsupportedVersion {
                expected: VERSION,
                actual,
            });
        }
        Ok(Self(T::decode(reader)?))
    }
}
