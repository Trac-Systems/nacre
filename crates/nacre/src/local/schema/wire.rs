//! Spec 13 Wire framing. Use the exposed owner readers where available and
//! nacre-codec's canonical NBE primitives for the other embedded records.

use nacre_codec::{BoundedString, Decode, Error, Reader, VarU64};
use nacre_ledger::CompactFiling;
use nacre_rules::{
    Proposal,
    outcome::{FACTORS, INITIAL_FAMILIES, MAX_POOL_BYTES, MAX_SCALE},
};
use nacre_store::{RELEASE_BYTES, Release};

use super::super::{
    human_tx::safety,
    manifest::{
        SAFETY_COMMIT, SAFETY_OPEN,
        schema::{Code, SUBMIT_LANES},
    },
};

type Result<T> = std::result::Result<T, Error>;

const HYBRID_KEY: usize = 1 + 1952 + 32;
const HYBRID_SLH_KEY: usize = 1 + 32 + 32;
const PASSKEY: usize = 1 + 33;
const HYBRID_SIG: usize = 1 + 3309 + 64;
const HYBRID_SLH_SIG: usize = 1 + 7856 + 64;
const AUTH_RULE_MAX: usize = 1 + 2 * (1 + 2 + 1 + 3 * (HYBRID_KEY + 2)) + 4;
const EXAM_POST_MAX: usize = 32768;
const ITEM_DISPUTE_MAX: usize = 2648;
const LARGE_TX_MAX: usize = 196608;
const SIGNED_TX_MAX: usize = 65536;
// The Pool 3 roster bounds the 05 Plan 2 level count: the 304-byte smallest
// catalog prefix, the 18-byte extension header and a three-byte count leave
// 12 bytes per family. The longest Plan is 6 + b(C) + C bytes at that count.
const POOL_PREFIX_MIN: usize = 5 + 1 + 7 * (1 + 4 + 1 + 32) + 32;
pub(in crate::local) const PLAN_FAMILIES_MAX: usize =
    (MAX_POOL_BYTES - POOL_PREFIX_MIN - 18 - 3) / 12;
pub(in crate::local) const PLAN_MAX: usize = 6 + 3 + PLAN_FAMILIES_MAX;
const BAD: Error = Error::InvalidValue("local Wire framing");

#[derive(Clone, Copy)]
pub(in crate::local) enum Owner {
    Action,
    Key,
    LayerRef,
    Mode,
    PendingRecovery,
    Plan,
    Proof,
    PublicKey,
    Region,
    Release,
    Sig,
    Slice,
    Sponsor,
    TabOpen,
    Target,
}

impl Owner {
    pub(super) fn named(name: &str) -> Option<Self> {
        Some(match name {
            "Action" => Self::Action,
            "Key" => Self::Key,
            "LayerRef" => Self::LayerRef,
            "Mode03" => Self::Mode,
            "PendingRecovery" => Self::PendingRecovery,
            "Plan" => Self::Plan,
            "Proof" => Self::Proof,
            "PublicKey" => Self::PublicKey,
            "Region" => Self::Region,
            "Release" => Self::Release,
            "Sig" => Self::Sig,
            "Slice" => Self::Slice,
            "Sponsor" => Self::Sponsor,
            "TabOpen" => Self::TabOpen,
            "Target" => Self::Target,
            _ => return None,
        })
    }

    pub(super) fn max(self) -> usize {
        match self {
            Self::Action => LARGE_TX_MAX,
            Self::Key => 2 + HYBRID_KEY,
            Self::LayerRef => 5,
            Self::Mode => 33,
            Self::PendingRecovery => AUTH_RULE_MAX + 8,
            Self::Plan => PLAN_MAX,
            Self::Proof => 1 + 16 * HYBRID_SLH_SIG,
            Self::PublicKey => HYBRID_KEY,
            Self::Region => nacre_store::Region::MAX_ENCODED_LEN,
            Self::Release => RELEASE_BYTES,
            Self::Sig => 2 + HYBRID_SLH_SIG,
            Self::Slice => 1 + 2 + 128,
            Self::Sponsor => 43 + AUTH_RULE_MAX,
            Self::TabOpen => 56 + 2 + HYBRID_KEY,
            Self::Target => nacre_ledger::evidence::Target::MAX_ENCODED_LEN,
        }
    }

    pub(super) fn validate(self, text: &str, tag: Option<u8>) -> std::result::Result<(), Code> {
        let bytes = decode_base64(text, self.max(), |len, first| {
            let width = match self {
                Self::Action => {
                    let actual = first.ok_or(Code::InvalidArgument)?;
                    if tag.is_some_and(|tag| tag != actual) {
                        return Err(Code::InvalidArgument);
                    }
                    if let Some(width) = action_width(actual) {
                        return exact_size(len, width + 1);
                    }
                    let max = match actual {
                        53 => LARGE_TX_MAX,
                        40 => 1 + 3 + 65536 + 3 + 16384 + 8,
                        55 => 1 + ITEM_DISPUTE_MAX,
                        57 => EXAM_POST_MAX,
                        _ => SIGNED_TX_MAX,
                    };
                    if len > max {
                        return Err(Code::TooLarge);
                    }
                    return Ok(());
                }
                Self::Mode => match first {
                    Some(0) => 1,
                    Some(1) => 33,
                    _ => return Err(Code::InvalidArgument),
                },
                Self::PublicKey => match first {
                    Some(0) => HYBRID_KEY,
                    Some(1) => HYBRID_SLH_KEY,
                    Some(2) => PASSKEY,
                    _ => return Err(Code::InvalidArgument),
                },
                Self::Release => RELEASE_BYTES,
                Self::Key => return either_size(len, 1 + HYBRID_SLH_KEY, 2 + HYBRID_KEY),
                Self::Sig => return either_size(len, 2 + HYBRID_SIG, 2 + HYBRID_SLH_SIG),
                Self::TabOpen => return either_size(len, 57 + HYBRID_SLH_KEY, 58 + HYBRID_KEY),
                Self::Slice => match first {
                    Some(0) => 1,
                    Some(1) => 9,
                    Some(2) => 5,
                    Some(3) => return Ok(()),
                    _ => return Err(Code::InvalidArgument),
                },
                _ => return Ok(()),
            };
            exact_size(len, width)
        })?;
        let mut reader = Reader::new(&bytes);
        self.read(&mut reader)
            .and_then(|()| require(reader.remaining() == 0))
            .map_err(|error| match error {
                Error::LengthLimit { .. } => Code::TooLarge,
                Error::AllocationFailed => Code::Internal,
                _ => Code::InvalidArgument,
            })
    }

    fn read(self, reader: &mut Reader<'_>) -> Result<()> {
        match self {
            Self::Action => action(reader),
            Self::Key => hybrid(reader, false),
            Self::LayerRef => match u8::decode(reader)? {
                0 => take(reader, 4),
                1 => Ok(()),
                _ => Err(BAD),
            },
            Self::Mode => mode(reader),
            Self::PendingRecovery => {
                auth_rule(reader, true, true)?;
                take(reader, 8)
            }
            Self::Plan => plan(reader),
            Self::Proof => proof(reader),
            Self::PublicKey => public_key(reader).map(|_| ()),
            Self::Region => nacre_store::Region::decode_from(reader)
                .map(|_| ())
                .map_err(|_| BAD),
            Self::Release => release(reader),
            Self::Sig => hybrid(reader, true),
            Self::Slice => match u8::decode(reader)? {
                0 => Ok(()),
                1 => take(reader, 8),
                2 => take(reader, 4),
                3 => BoundedString::<128>::decode(reader).map(|_| ()),
                _ => Err(BAD),
            },
            Self::Sponsor => {
                take(reader, 32)?;
                lane(reader)?;
                take(reader, 8)?;
                optional(reader, |r| auth_rule(r, true, true))
            }
            Self::TabOpen => tab_open(reader),
            Self::Target => nacre_ledger::evidence::Target::decode(reader).map(|_| ()),
        }
    }
}

fn exact_size(len: usize, expected: usize) -> std::result::Result<(), Code> {
    if len == expected {
        Ok(())
    } else {
        Err(Code::InvalidArgument)
    }
}

fn either_size(len: usize, a: usize, b: usize) -> std::result::Result<(), Code> {
    if len == a || len == b {
        Ok(())
    } else {
        Err(Code::InvalidArgument)
    }
}

pub(super) const fn base64_len(bytes: usize) -> usize {
    (bytes * 4).div_ceil(3)
}

fn sextet(byte: u8) -> Option<u8> {
    Some(match byte {
        b'A'..=b'Z' => byte - b'A',
        b'a'..=b'z' => byte - b'a' + 26,
        b'0'..=b'9' => byte - b'0' + 52,
        b'-' => 62,
        b'_' => 63,
        _ => return None,
    })
}

pub(super) fn base64_size(text: &str, max: usize) -> std::result::Result<usize, Code> {
    let extra = text.len() % 4;
    let size = text.len() / 4 * 3 + extra.saturating_sub(1);
    if size > max {
        return Err(Code::TooLarge);
    }
    let tail_mask = match extra {
        0 => 0,
        2 => 15,
        3 => 3,
        _ => return Err(Code::InvalidArgument),
    };
    if !text.bytes().all(|byte| sextet(byte).is_some())
        || text.bytes().last().and_then(sextet).unwrap_or(0) & tail_mask != 0
    {
        return Err(Code::InvalidArgument);
    }
    Ok(size)
}

pub(in crate::local) fn first_byte(text: &str) -> Option<u8> {
    let mut symbols = text.bytes();
    Some((sextet(symbols.next()?)? << 2) | (sextet(symbols.next()?)? >> 4))
}

fn decode_base64(
    text: &str,
    max: usize,
    owner_length: impl FnOnce(usize, Option<u8>) -> std::result::Result<(), Code>,
) -> std::result::Result<Vec<u8>, Code> {
    let size = base64_size(text, max)?;
    owner_length(size, first_byte(text))?;
    let mut bytes = Vec::new();
    bytes.try_reserve_exact(size).map_err(|_| Code::Internal)?;
    let mut accumulator = 0u16;
    let mut bits = 0;
    for byte in text.bytes() {
        accumulator = (accumulator << 6) | u16::from(sextet(byte).ok_or(Code::InvalidArgument)?);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            bytes.push((accumulator >> bits) as u8);
        }
    }
    Ok(bytes)
}

fn require(condition: bool) -> Result<()> {
    if condition { Ok(()) } else { Err(BAD) }
}

fn take(reader: &mut Reader<'_>, bytes: usize) -> Result<()> {
    reader.take(bytes).map(|_| ())
}

fn count(reader: &mut Reader<'_>, max: usize) -> Result<usize> {
    let length = VarU64::decode(reader)?.0;
    if length > max as u64 {
        return Err(Error::LengthLimit { length, max });
    }
    Ok(length as usize)
}

fn counted(reader: &mut Reader<'_>, max: usize, width: usize) -> Result<usize> {
    let length = count(reader, max)?;
    take(reader, length * width)?;
    Ok(length)
}

fn optional(
    reader: &mut Reader<'_>,
    read: impl FnOnce(&mut Reader<'_>) -> Result<()>,
) -> Result<()> {
    match u8::decode(reader)? {
        0 => Ok(()),
        1 => read(reader),
        _ => Err(BAD),
    }
}

fn version(reader: &mut Reader<'_>, expected: u16) -> Result<()> {
    require(u16::decode(reader)? == expected)
}

fn domain(reader: &mut Reader<'_>) -> Result<()> {
    version(reader, 1)?;
    require(nacre_codec::Network::from_id(u32::decode(reader)?).is_some())?;
    take(reader, 4)
}

fn lane(reader: &mut Reader<'_>) -> Result<()> {
    require(usize::from(u16::decode(reader)?) < SUBMIT_LANES)
}

fn release(reader: &mut Reader<'_>) -> Result<()> {
    Release::decode_from(reader).map(|_| ()).map_err(|_| BAD)
}

fn mode(reader: &mut Reader<'_>) -> Result<()> {
    optional(reader, |r| take(r, 32))
}

fn public_key<'a>(reader: &mut Reader<'a>) -> Result<&'a [u8]> {
    let start = reader.remaining_bytes();
    let width = match u8::decode(reader)? {
        0 => HYBRID_KEY,
        1 => HYBRID_SLH_KEY,
        2 => PASSKEY,
        _ => return Err(BAD),
    };
    take(reader, width - 1)?;
    Ok(&start[..width])
}

fn hybrid(reader: &mut Reader<'_>, signature: bool) -> Result<()> {
    let max = if signature {
        HYBRID_SLH_SIG
    } else {
        HYBRID_KEY
    };
    let length = count(reader, max)?;
    let bytes = reader.take(length)?;
    require(matches!(
        (signature, bytes.first(), length),
        (true, Some(0), HYBRID_SIG)
            | (true, Some(1), HYBRID_SLH_SIG)
            | (false, Some(0), HYBRID_KEY)
            | (false, Some(1), HYBRID_SLH_KEY)
    ))
}

fn proof(reader: &mut Reader<'_>) -> Result<()> {
    let length = count(reader, 16)?;
    reader.require(length)?;
    for _ in 0..length {
        match u8::decode(reader)? {
            0 => take(reader, HYBRID_SIG - 1)?,
            1 => take(reader, HYBRID_SLH_SIG - 1)?,
            2 => {
                counted(reader, 512, 1)?;
                counted(reader, 1024, 1)?;
                take(reader, 64)?;
            }
            3 => {}
            _ => return Err(BAD),
        }
    }
    Ok(())
}

fn auth_rule(reader: &mut Reader<'_>, recovery: bool, active: bool) -> Result<()> {
    match u8::decode(reader)? {
        0 => {
            let key = public_key(reader)?;
            require(!active || key[0] != 2)
        }
        1 => {
            let threshold = u32::from(u16::decode(reader)?);
            let mut last = None;
            let mut total = 0;
            let mut passkey = 0;
            for _ in 0..count(reader, 3)? {
                let key = public_key(reader)?;
                require(last.is_none_or(|last| last < key))?;
                let weight = u32::from(u16::decode(reader)?);
                require(!active || weight > 0)?;
                total += weight;
                if key[0] == 2 {
                    passkey += weight;
                }
                last = Some(key);
            }
            require(!active || (threshold <= total && threshold > passkey))
        }
        2 if recovery => {
            auth_rule(reader, false, active)?;
            auth_rule(reader, false, active)?;
            let delay = u32::decode(reader)?;
            require(!active || (1..=52560).contains(&delay))
        }
        _ => Err(BAD),
    }
}

fn sorted<'a>(
    reader: &mut Reader<'a>,
    max: usize,
    mut key: impl FnMut(&mut Reader<'a>) -> Result<&'a [u8]>,
) -> Result<()> {
    let mut last = None;
    for _ in 0..count(reader, max)? {
        let item = key(reader)?;
        require(last.is_none_or(|last| last < item))?;
        last = Some(item);
    }
    Ok(())
}

fn session(reader: &mut Reader<'_>) -> Result<()> {
    public_key(reader)?;
    optional(reader, |r| public_key(r).map(|_| ()))?;
    take(reader, 8)?;
    sorted(reader, 8, |r| {
        let asset = r.take(32)?;
        take(r, 16)?;
        Ok(asset)
    })?;
    optional(reader, |r| sorted(r, 64, |r| r.take(32)))?;
    take(reader, 8 + 2)?;
    sorted(reader, 8, |r| {
        let start = r.remaining_bytes();
        take(r, 32)?;
        BoundedString::<64>::decode(r)?;
        take(r, 32)?;
        let key = &start[..start.len() - r.remaining()];
        take(r, 16)?;
        Ok(key)
    })
}

fn tab_open(reader: &mut Reader<'_>) -> Result<()> {
    take(reader, 56)?;
    hybrid(reader, false)
}

fn action_width(tag: u8) -> Option<usize> {
    Some(match tag {
        0 => 80,
        4 => 36,
        6 => 0,
        7 | 8 | 12 | 14 | 15 | 17 | 18 | 20 | 21 | 24 | 26 | 27 | 39 | 43 => 32,
        9 => 88,
        10 => 121,
        16 | 19 => 104,
        13 => 120,
        22 => 88,
        25 => 25,
        34 | 37 => 48,
        56 => 81,
        _ => return None,
    })
}

fn action(reader: &mut Reader<'_>) -> Result<()> {
    let tag = u8::decode(reader)?;
    match tag {
        10 => {
            take(reader, 80)?;
            bool::decode(reader)?;
            take(reader, 40)
        }
        25 => {
            bool::decode(reader)?;
            take(reader, 24)
        }
        56 => {
            take(reader, 32)?;
            require(u8::decode(reader)? <= 6)?;
            take(reader, 48)
        }
        tag if action_width(tag).is_some() => take(reader, action_width(tag).ok_or(BAD)?),
        1 => {
            take(reader, 32)?;
            counted(reader, 256, 48).map(|_| ())
        }
        2 | 5 => auth_rule(reader, true, false),
        3 => session(reader),
        11 => {
            take(reader, 32)?;
            optional(reader, |r| counted(r, 64, 1).map(|_| ()))
        }
        23 => {
            take(reader, 32)?;
            version(reader, 1)?;
            for _ in 0..count(reader, 16)? {
                counted(reader, 4096, 4)?;
                take(reader, 4)?;
            }
            Ok(())
        }
        28..=31 => {
            BoundedString::<63>::decode(reader)?;
            take(reader, if tag < 30 { 1 } else { 32 })
        }
        32 => {
            if bool::decode(reader)? {
                optional(reader, |r| take(r, 8))?;
            } else {
                take(reader, 1)?;
                optional(reader, |r| take(r, 16))?;
            }
            optional(reader, |r| take(r, 32))?;
            take(reader, 32)
        }
        33 | 35 => {
            take(reader, if tag == 33 { 80 } else { 32 })?;
            optional(reader, |r| take(r, 32))
        }
        36 => tab_open(reader),
        38 => {
            domain(reader)?;
            take(reader, 56)?;
            hybrid(reader, true)
        }
        40 => {
            counted(reader, 65536, 1)?;
            counted(reader, 16384, 1)?;
            take(reader, 8)
        }
        41 => {
            take(reader, 32)?;
            BoundedString::<64>::decode(reader)?;
            counted(reader, 16384, 1)?;
            take(reader, 24)
        }
        42 => {
            public_key(reader)?;
            take(reader, 16)
        }
        50 => Proposal::decode(reader).map(|_| ()),
        51 | 52 => {
            take(reader, 32 + 1216)?;
            hybrid(reader, false)?;
            take(reader, 32)
        }
        53 => provider_dispute(reader),
        // Policy 1 carries the compact Filing 1. The legacy ItemDispute 2
        // stays for policy-0 targets. Dispatch selects by the target's rules.
        55 => match reader.remaining_bytes() {
            [1, 0, ..] => CompactFiling::read(reader).map(|_| ()),
            _ => item_dispute(reader),
        },
        57 => exam_open(reader),
        SAFETY_COMMIT | SAFETY_OPEN => safety::frame(tag, reader),
        _ => Err(Error::UnknownEnumTag(tag)),
    }
}

fn provider_dispute(reader: &mut Reader<'_>) -> Result<()> {
    // ReceiptCore, Sig, Request, Announcement, Generation, position (14 §7).
    domain(reader)?;
    take(reader, 32 + 8 + 32)?;
    release(reader)?;
    take(reader, 32 + 8 + 32 + 32 + 4 + 4 + 16 * 3)?;
    hybrid(reader, true)?;
    domain(reader)?;
    take(reader, 32 + 8 + 32 + 8 + 32)?;
    release(reader)?;
    take(reader, 32)?;
    counted(reader, 1048576, 4)?;
    mode(reader)?;
    take(reader, 4 + 16 + 16)?;
    domain(reader)?;
    take(reader, 32 + 8 + 32)?;
    sorted(reader, 4, |r| {
        let start = r.remaining_bytes();
        release(r)?;
        Ok(&start[..RELEASE_BYTES])
    })?;
    take(reader, 16 + 16 + 4 + 4 + 4 + 8)?;
    hybrid(reader, true)?;
    counted(reader, 1048576, 4)?;
    // The evidence format preserves any reason byte for adjudication.
    take(reader, 1 + 4)
}

fn item_dispute(reader: &mut Reader<'_>) -> Result<()> {
    version(reader, 2)?;
    take(reader, 32 + 8 + 2)?;
    let kind = u8::decode(reader)?;
    require(kind <= 24)?;
    take(reader, 4)?;
    for _ in 0..2 {
        take(reader, 8)?;
        counted(reader, 4, 8)?;
    }
    if kind >= 17 {
        for _ in 0..2 {
            require(counted(reader, 64, 4)? > 0)?;
        }
    }
    // Path validity is decided against the on-chain item at dispatch.
    version(reader, 1)?;
    take(reader, 16)?;
    counted(reader, 64, 32).map(|_| ())
}

/// 05 Plan 2 framing without the roster: `2:u16, scale:u32, levels:list<u8>`.
/// The owner binds the level count and the scale-one rule to the registry.
fn plan(reader: &mut Reader<'_>) -> Result<()> {
    version(reader, 2)?;
    let scale = u32::decode(reader)?;
    require(scale == 0 || (scale.is_power_of_two() && scale <= MAX_SCALE))?;
    let count = count(reader, PLAN_FAMILIES_MAX)?;
    require(count >= INITIAL_FAMILIES as usize)?;
    require(
        reader
            .take(count)?
            .iter()
            .all(|&level| usize::from(level) < FACTORS.len()),
    )
}

fn exam_open(reader: &mut Reader<'_>) -> Result<()> {
    take(reader, 96)?;
    require(u8::decode(reader)? <= 6)?;
    let initial = reader.remaining_bytes();
    let mut source = Reader::new(&initial[..initial.len().min(4096)]);
    version(&mut source, 1)?;
    BoundedString::<128>::decode(&mut source)?;
    BoundedString::<2048>::decode(&mut source)?;
    BoundedString::<256>::decode(&mut source)?;
    BoundedString::<64>::decode(&mut source)?;
    BoundedString::<2048>::decode(&mut source)?;
    take(&mut source, 96)?;
    BoundedString::<4096>::decode(&mut source)?;
    take(reader, initial.len().min(4096) - source.remaining())?;
    for max in [8192, 4096, 4096] {
        version(reader, 1)?;
        counted(reader, max, 1)?;
    }
    counted(reader, 4096, 4)?;
    take(reader, 16)
}

#[cfg(test)]
#[path = "wire/interface_inventory.rs"]
mod interface_inventory;
