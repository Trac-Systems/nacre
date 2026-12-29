//! Spec 11 §6 bounded direct pieces. These are unverified bytes. Staging,
//! cross-part consistency and installation remain with the object owner.
use crate::gossip::{Inv, object_limit, possible_length, transport_only, version};
use crate::message::VERSION;
use nacre_codec::{BoundedBytes, Decode, Encode, Error, Hash, List, Reader, VarU64};
use std::sync::Arc;

use crate::quota::Reservation;

pub const PART_BYTES: usize = 1_048_576;
/// Part bytes share their storage and pending reservation across queue owners.
#[derive(Clone)]
pub struct Part {
    bytes: Arc<BoundedBytes<PART_BYTES>>,
    reservation: Option<Arc<Reservation>>,
}

impl Part {
    pub fn new(bytes: Vec<u8>) -> Result<Self, Error> {
        Ok(Self::from_bytes(BoundedBytes::new(bytes)?))
    }

    fn from_bytes(bytes: BoundedBytes<PART_BYTES>) -> Self {
        Self {
            bytes: Arc::new(bytes),
            reservation: None,
        }
    }

    pub fn as_slice(&self) -> &[u8] {
        self.bytes.as_slice()
    }

    /// Transfer the bytes to an owner with its own accounting.
    pub fn into_inner(self) -> Vec<u8> {
        Arc::try_unwrap(self.bytes)
            .unwrap_or_else(|bytes| (*bytes).clone())
            .into_inner()
    }

    #[cfg_attr(windows, allow(dead_code))]
    pub(crate) fn reserve(&mut self, reservation: Arc<Reservation>) {
        self.reservation = Some(reservation);
    }
}

impl std::fmt::Debug for Part {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.bytes.fmt(formatter)
    }
}

impl PartialEq for Part {
    fn eq(&self, other: &Self) -> bool {
        self.bytes == other.bytes
    }
}
impl Eq for Part {}

impl Encode for Part {
    fn encode(&self, out: &mut Vec<u8>) {
        self.bytes.encode(out);
    }
}

impl Decode for Part {
    const MIN_ENCODED_LEN: usize = BoundedBytes::<PART_BYTES>::MIN_ENCODED_LEN;

    fn decode(reader: &mut Reader<'_>) -> Result<Self, Error> {
        Ok(Self::from_bytes(BoundedBytes::decode(reader)?))
    }
}

pub type PeerHints = List<Hash, 16>;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Get {
    pub request: u64,
    pub kind: u8,
    pub id: Hash,
    pub offset: u64,
    pub length: u32,
}

impl Get {
    pub fn from_inventory(request: u64, inv: Inv, offset: u64) -> Result<Self, Error> {
        inv.check()?;
        let get = Self {
            request,
            kind: inv.kind,
            id: inv.id,
            offset,
            length: part_length(inv.length, offset)?,
        };
        get.check()?;
        Ok(get)
    }

    pub fn check(&self) -> Result<(), Error> {
        let cap = object_limit(self.kind).ok_or(Error::InvalidValue("get kind"))?;
        if !self.offset.is_multiple_of(PART_BYTES as u64)
            || !(1..=PART_BYTES as u32).contains(&self.length)
            || (!(self.unknown_length() && !transport_only(self.kind))
                && self
                    .offset
                    .checked_add(u64::from(self.length))
                    .is_none_or(|end| end > cap))
        {
            return Err(Error::InvalidValue("get range"));
        }
        Ok(())
    }

    fn unknown_length(&self) -> bool {
        self.offset == 0 && self.length == PART_BYTES as u32
    }
}

fn part_length(total: u64, offset: u64) -> Result<u32, Error> {
    if offset >= total {
        return Err(Error::InvalidValue("part offset"));
    }
    Ok((total - offset).min(PART_BYTES as u64) as u32)
}

impl Encode for Get {
    fn encode(&self, out: &mut Vec<u8>) {
        VERSION.encode(out);
        self.request.encode(out);
        self.kind.encode(out);
        self.id.encode(out);
        self.offset.encode(out);
        self.length.encode(out);
    }
}

impl Decode for Get {
    const MIN_ENCODED_LEN: usize = 55;
    fn decode(reader: &mut Reader<'_>) -> Result<Self, Error> {
        version(reader, VERSION)?;
        let get = Self {
            request: u64::decode(reader)?,
            kind: u8::decode(reader)?,
            id: Hash::decode(reader)?,
            offset: u64::decode(reader)?,
            length: u32::decode(reader)?,
        };
        get.check()?;
        Ok(get)
    }
}

/// Data begins with the entire Get, retaining just one version.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Data {
    pub get: Get,
    pub total: u64,
    pub content: Option<Part>,
}

impl Data {
    pub fn check(&self) -> Result<(), Error> {
        check_part(
            self.get,
            self.total,
            self.content.as_ref().map(|b| b.as_slice().len() as u64),
        )
    }

    /// Check the exact request and, when known, the advertised or already
    /// staged object length. An absent part never changes the expected total.
    pub fn check_for(&self, get: Get, expected_total: Option<u64>) -> Result<(), Error> {
        self.check()?;
        if self.get != get || (self.total != 0 && expected_total.is_some_and(|n| n != self.total)) {
            return Err(Error::InvalidValue("data echo"));
        }
        Ok(())
    }
}

fn check_part(get: Get, total: u64, count: Option<u64>) -> Result<(), Error> {
    get.check()?;
    if total == 0 && count.is_none() {
        return Ok(());
    }
    let size = part_length(total, get.offset)?;
    if !possible_length(get.kind, total)
        || (get.length != size && !(get.unknown_length() && !transport_only(get.kind)))
        || count != Some(u64::from(size))
    {
        return Err(Error::InvalidValue("data range"));
    }
    Ok(())
}

impl Encode for Data {
    fn encode(&self, out: &mut Vec<u8>) {
        self.get.encode(out);
        self.total.encode(out);
        self.content.encode(out);
    }
}

impl Decode for Data {
    const MIN_ENCODED_LEN: usize = Get::MIN_ENCODED_LEN + 9;
    fn decode(reader: &mut Reader<'_>) -> Result<Self, Error> {
        let get = Get::decode(reader)?;
        let total = u64::decode(reader)?;
        let count = if bool::decode(reader)? {
            Some(VarU64::decode(reader)?.0)
        } else {
            None
        };
        check_part(get, total, count)?;
        let content = match count {
            None => None,
            Some(n) => {
                let bytes = reader.take(n as usize)?;
                let mut part = Vec::new();
                part.try_reserve_exact(bytes.len())
                    .map_err(|_| Error::AllocationFailed)?;
                part.extend_from_slice(bytes);
                Some(Part::new(part)?)
            }
        };
        Ok(Self {
            get,
            total,
            content,
        })
    }
}
