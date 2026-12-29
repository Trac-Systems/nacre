use crate::{Decode, Encode, Error, Reader, VarU64};
use unicode_normalization::is_nfc;

fn check_length<const MAX: usize>(length: u64) -> Result<usize, Error> {
    let count = usize::try_from(length).map_err(|_| Error::LengthLimit { length, max: MAX })?;
    if count > MAX {
        return Err(Error::LengthLimit { length, max: MAX });
    }
    Ok(count)
}

/// Check the declared count and the minimum possible encoded size before
/// allocating. Elements can have variable widths, so decode them individually.
fn read_count<T: Decode, const MAX: usize>(reader: &mut Reader<'_>) -> Result<usize, Error> {
    let count = check_length::<MAX>(VarU64::decode(reader)?.0)?;
    let needed = count
        .checked_mul(T::MIN_ENCODED_LEN)
        .ok_or(Error::LengthOverflow)?;
    reader.require(needed)?;
    Ok(count)
}

fn encode_count(count: usize, out: &mut Vec<u8>) {
    VarU64(count as u64).encode(out);
}

fn read_bytes<'a, const MAX: usize>(reader: &mut Reader<'a>) -> Result<&'a [u8], Error> {
    let count = read_count::<u8, MAX>(reader)?;
    reader.take(count)
}

fn encode_bytes(bytes: &[u8], out: &mut Vec<u8>) {
    encode_count(bytes.len(), out);
    out.extend_from_slice(bytes);
}

fn copy_bytes(bytes: &[u8]) -> Result<Vec<u8>, Error> {
    let mut value = Vec::new();
    value
        .try_reserve_exact(bytes.len())
        .map_err(|_| Error::AllocationFailed)?;
    value.extend_from_slice(bytes);
    Ok(value)
}

/// Length-prefixed bytes with a maximum length in bytes.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BoundedBytes<const MAX: usize>(Vec<u8>);

impl<const MAX: usize> BoundedBytes<MAX> {
    pub fn new(bytes: Vec<u8>) -> Result<Self, Error> {
        check_length::<MAX>(bytes.len() as u64)?;
        Ok(Self(bytes))
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.0
    }

    pub fn into_inner(self) -> Vec<u8> {
        self.0
    }
}

impl<const MAX: usize> Encode for BoundedBytes<MAX> {
    fn encode(&self, out: &mut Vec<u8>) {
        encode_bytes(&self.0, out);
    }
}

impl<const MAX: usize> Decode for BoundedBytes<MAX> {
    const MIN_ENCODED_LEN: usize = 1;

    fn decode(reader: &mut Reader<'_>) -> Result<Self, Error> {
        Ok(Self(copy_bytes(read_bytes::<MAX>(reader)?)?))
    }
}

/// Length-prefixed NFC UTF-8. MAX counts bytes, not Unicode scalar values.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BoundedString<const MAX: usize>(String);

fn check_nfc(value: &str) -> Result<(), Error> {
    if !is_nfc(value) {
        return Err(Error::NonNfcString);
    }
    Ok(())
}

impl<const MAX: usize> BoundedString<MAX> {
    pub fn new(value: String) -> Result<Self, Error> {
        check_length::<MAX>(value.len() as u64)?;
        check_nfc(&value)?;
        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn into_inner(self) -> String {
        self.0
    }
}

impl<const MAX: usize> Encode for BoundedString<MAX> {
    fn encode(&self, out: &mut Vec<u8>) {
        encode_bytes(self.0.as_bytes(), out);
    }
}

impl<const MAX: usize> Decode for BoundedString<MAX> {
    const MIN_ENCODED_LEN: usize = 1;

    fn decode(reader: &mut Reader<'_>) -> Result<Self, Error> {
        let bytes = read_bytes::<MAX>(reader)?;
        let value = std::str::from_utf8(bytes).map_err(|_| Error::InvalidUtf8)?;
        check_nfc(value)?;
        let mut owned = String::new();
        owned
            .try_reserve_exact(value.len())
            .map_err(|_| Error::AllocationFailed)?;
        owned.push_str(value);
        Ok(Self(owned))
    }
}

/// A length-prefixed sequence with at most MAX elements.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct List<T, const MAX: usize>(Vec<T>);

impl<T, const MAX: usize> List<T, MAX> {
    pub fn new(items: Vec<T>) -> Result<Self, Error> {
        check_length::<MAX>(items.len() as u64)?;
        Ok(Self(items))
    }

    pub fn as_slice(&self) -> &[T] {
        &self.0
    }

    pub fn into_inner(self) -> Vec<T> {
        self.0
    }
}

impl<T: Encode, const MAX: usize> Encode for List<T, MAX> {
    fn encode(&self, out: &mut Vec<u8>) {
        encode_count(self.0.len(), out);
        for item in &self.0 {
            item.encode(out);
        }
    }
}

impl<T: Decode, const MAX: usize> Decode for List<T, MAX> {
    const MIN_ENCODED_LEN: usize = 1;

    fn decode(reader: &mut Reader<'_>) -> Result<Self, Error> {
        let count = read_count::<T, MAX>(reader)?;
        let mut items = Vec::new();
        for _ in 0..count {
            let item = T::decode(reader)?;
            // Grow only after an item has been successfully decoded. The
            // prefix alone never drives a reservation of the declared count.
            items.try_reserve(1).map_err(|_| Error::AllocationFailed)?;
            items.push(item);
        }
        Ok(Self(items))
    }
}

impl<T: Decode, const MAX: usize> List<T, MAX> {
    /// Decode into a single pre-sized allocation. The caller must admit the
    /// capacity and any allocations made by the element decoder.
    pub fn decode_presized(reader: &mut Reader<'_>) -> Result<Self, Error> {
        let count = read_count::<T, MAX>(reader)?;
        let mut items = Vec::new();
        items
            .try_reserve_exact(count)
            .map_err(|_| Error::AllocationFailed)?;
        for _ in 0..count {
            items.push(T::decode(reader)?);
        }
        Ok(Self(items))
    }
}

/// A list whose elements are strictly increasing by their NBE byte encoding.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SortedSet<T, const MAX: usize>(List<T, MAX>);

impl<T: Encode, const MAX: usize> SortedSet<T, MAX> {
    /// Construct a set from elements already ordered by their encoding.
    pub fn new(items: Vec<T>) -> Result<Self, Error> {
        let list = List::new(items)?;
        let mut previous: Option<Vec<u8>> = None;
        for value in list.as_slice() {
            let encoded = value.encode_to_vec();
            if previous.as_ref().is_some_and(|prev| prev >= &encoded) {
                return Err(Error::NonIncreasingSet);
            }
            previous = Some(encoded);
        }
        Ok(Self(list))
    }
}

impl<T, const MAX: usize> SortedSet<T, MAX> {
    pub fn as_slice(&self) -> &[T] {
        self.0.as_slice()
    }

    pub fn into_inner(self) -> Vec<T> {
        self.0.into_inner()
    }
}

impl<T: Encode, const MAX: usize> Encode for SortedSet<T, MAX> {
    fn encode(&self, out: &mut Vec<u8>) {
        self.0.encode(out);
    }
}

impl<T: Decode, const MAX: usize> Decode for SortedSet<T, MAX> {
    const MIN_ENCODED_LEN: usize = 1;

    fn decode(reader: &mut Reader<'_>) -> Result<Self, Error> {
        let count = read_count::<T, MAX>(reader)?;
        let mut items = Vec::new();
        let mut previous: Option<&[u8]> = None;
        for _ in 0..count {
            let before = reader.remaining_bytes();
            let item = T::decode(reader)?;
            let encoded = &before[..before.len() - reader.remaining()];
            if previous.is_some_and(|prev| prev >= encoded) {
                return Err(Error::NonIncreasingSet);
            }
            previous = Some(encoded);
            items.try_reserve(1).map_err(|_| Error::AllocationFailed)?;
            items.push(item);
        }
        Ok(Self(List(items)))
    }
}

impl<T: Decode, const MAX: usize> SortedSet<T, MAX> {
    /// Decode into a single pre-sized allocation, checking wire order.
    /// The caller must admit the capacity and the element decoder's work.
    pub fn decode_presized(reader: &mut Reader<'_>) -> Result<Self, Error> {
        let count = read_count::<T, MAX>(reader)?;
        let mut items = Vec::new();
        items
            .try_reserve_exact(count)
            .map_err(|_| Error::AllocationFailed)?;
        let mut previous: Option<&[u8]> = None;
        for _ in 0..count {
            let before = reader.remaining_bytes();
            let item = T::decode(reader)?;
            let encoded = &before[..before.len() - reader.remaining()];
            if previous.is_some_and(|prev| prev >= encoded) {
                return Err(Error::NonIncreasingSet);
            }
            previous = Some(encoded);
            items.push(item);
        }
        Ok(Self(List(items)))
    }
}
