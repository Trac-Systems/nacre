//! Inclusion framing only. Walk each action in the signed core to obtain
//! its actual permissions and route. Dynamic preconditions run at dispatch.
use nacre_codec::{
    BoundedBytes, BoundedString, Decode, Error, Hash, List, ListProof, Reader, VarU64,
};
use nacre_rules::trials::{ExamAttempts, TrainingVersion};

use super::{
    AuthorityAction, AuthorityCaps, AuthorityPolicy, CompactFiling,
    filing_wire::{frame_list_proof, safety::SafetyAction, version_one as v1},
};
use crate::exam::{EXAM_POST_BYTES, EXAM_POSTS, ExamOpen, ExamSeal};
use crate::{BountyTerms, BountyTest};

#[derive(Clone, Debug)]
pub(crate) enum BountyAction {
    Open(BountyTerms),
    Reveal(Hash, BountyTest),
    Settle(Hash),
}

#[derive(Clone, Debug)]
pub(crate) enum NativeAction {
    MiningGrant {
        key: Box<nacre_crypto::PublicKey>,
        limit: u128,
    },
    MiningClose(Hash),
    Dispute(Vec<u8>),
    Seal(ExamSeal),
    Open(Box<ExamOpen>),
    /// 58 or 59 under the safety profile.
    Safety(Box<SafetyAction>),
}

fn count(r: &mut Reader<'_>, max: usize) -> Result<usize, Error> {
    let length = VarU64::decode(r)?.0;
    if length > max as u64 {
        return Err(Error::LengthLimit { length, max });
    }
    Ok(length as usize)
}

fn frame_exam_open_source(bytes: &[u8]) -> Result<(), Error> {
    let mut opening = Reader::new(bytes);
    opening.take(96)?; // seal, salt and base
    if u8::decode(&mut opening)? > 6 {
        return Err(Error::InvalidValue("exam loss kind"));
    }

    // Frame the embedded Source with borrowed reads before ExamOpen allocates its fields.
    let mut source = Reader::new(&opening.remaining_bytes()[..opening.remaining().min(4096)]);
    v1(&mut source)?;
    for cap in [128, 2048, 256, 64, 2048] {
        let length = count(&mut source, cap)?;
        source.take(length)?;
    }
    source.take(96)?; // notices, provenance and original hashes
    let length = count(&mut source, 4096)?;
    source.take(length)?;
    Ok(())
}

pub fn read_item_dispute<'a>(
    r: &mut Reader<'a>,
) -> Result<(Hash, u64, u16, &'a [u8], ListProof), Error> {
    let start = r.remaining();
    let (target, comparison, position, item) = read_disputed_item(r)?;
    let proof = ListProof::decode(r)?;
    if start - r.remaining() > 2648 {
        return Err(Error::InvalidValue("item dispute size"));
    }
    Ok((target, comparison, position, item, proof))
}

/// 08 §§5.1, 6.5 framing of an embedded ItemDispute: version, lengths, the
/// list maximum and the byte cap. The path's depth for its index and count is
/// a dispatch predicate, checked by `read_item_dispute`.
fn frame_item_dispute(r: &mut Reader<'_>) -> Result<(), Error> {
    let start = r.remaining();
    read_disputed_item(r)?;
    frame_list_proof(r)?;
    if start - r.remaining() > 2648 {
        return Err(Error::InvalidValue("item dispute size"));
    }
    Ok(())
}

fn read_disputed_item<'a>(r: &mut Reader<'a>) -> Result<(Hash, u64, u16, &'a [u8]), Error> {
    let actual = u16::decode(r)?;
    if actual != 2 {
        return Err(Error::UnsupportedVersion {
            expected: 2,
            actual,
        });
    }
    let target = Hash::decode(r)?;
    let item = r.remaining_bytes();
    let comparison = u64::decode(r)?;
    let position = u16::decode(r)?;
    let kind = u8::decode(r)?;
    r.take(4)?;
    for _ in 0..2 {
        r.take(8)?;
        List::<u64, 4>::decode(r)?;
    }
    match kind {
        0..=16 => {}
        17..=24 => {
            for _ in 0..2 {
                if List::<u32, 64>::decode(r)?.as_slice().is_empty() {
                    return Err(Error::InvalidValue("empty generated history"));
                }
            }
        }
        _ => return Err(Error::InvalidValue("disputed item kind")),
    }
    let item = &item[..item.len() - r.remaining()];
    Ok((target, comparison, position, item))
}

fn domain(r: &mut Reader<'_>) -> Result<(), Error> {
    v1(r)?;
    if u32::decode(r)? == 0 {
        return Err(Error::InvalidValue("zero network"));
    }
    r.take(4)?;
    Ok(())
}

fn binary(r: &mut Reader<'_>) -> Result<bool, Error> {
    bool::decode(r)
}

fn items(r: &mut Reader<'_>, max: usize, width: usize) -> Result<(), Error> {
    let n = count(r, max)?;
    r.take(n.checked_mul(width).ok_or(Error::LengthOverflow)?)?;
    Ok(())
}

fn hybrid(r: &mut Reader<'_>, caps: AuthorityCaps, signature: bool) -> Result<(), Error> {
    let n = count(
        r,
        if signature {
            caps.sig_bytes
        } else {
            caps.key_bytes
        },
    )?;
    match (signature, r.take(n)?.first(), n) {
        (true, Some(0), 3374)
        | (true, Some(1), 7921)
        | (false, Some(0), 1985)
        | (false, Some(1), 65) => Ok(()),
        _ => Err(Error::InvalidValue("nested hybrid encoding")),
    }
}

fn release(r: &mut Reader<'_>) -> Result<(), Error> {
    domain(r)?;
    r.take(32 + 8 + 32)?;
    Ok(())
}

pub fn read_provider_dispute(r: &mut Reader<'_>, caps: AuthorityCaps) -> Result<(), Error> {
    // 14 ReceiptCore, Sig, Request, Announcement, Generation, position.
    domain(r)?;
    r.take(32 + 8 + 32)?;
    release(r)?;
    r.take(32 + 8 + 32 + 32 + 4 + 4 + 16 * 3)?;
    hybrid(r, caps, true)?;
    domain(r)?;
    r.take(32 + 8 + 32 + 8 + 32)?;
    release(r)?;
    r.take(32)?;
    items(r, 1048576, 4)?;
    if binary(r)? {
        r.take(32)?;
    }
    r.take(4 + 16 + 16)?;
    domain(r)?;
    r.take(32 + 8 + 32)?;
    let mut previous = None;
    for _ in 0..count(r, 4)? {
        let bytes = r.remaining_bytes();
        release(r)?;
        let current = &bytes[..bytes.len() - r.remaining()];
        if previous.is_some_and(|prior| prior >= current) {
            return Err(Error::InvalidValue("quote releases out of order"));
        }
        previous = Some(current);
    }
    r.take(16 + 16 + 4 + 4 + 4 + 8)?;
    hybrid(r, caps, true)?;
    items(r, 1048576, 4)?;
    r.take(1 + 4)?;
    Ok(())
}

fn ordinary(tag: u8, r: &mut Reader<'_>, caps: AuthorityCaps) -> Result<(), Error> {
    match tag {
        9 => {
            r.take(32 + 16 + 32 + 8)?;
        }
        10 => {
            r.take(32 + 16 + 32)?;
            binary(r)?;
            r.take(32 + 8)?;
        }
        11 => {
            r.take(32)?;
            Option::<BoundedBytes<64>>::decode(r)?;
        }
        12 | 14 | 15 | 17 | 18 | 20 | 21 | 26 | 27 | 39 => {
            r.take(32)?;
        }
        13 => {
            r.take(32 + 16 + 32 + 32 + 8)?;
        }
        16 | 19 => {
            r.take(32 + 16 + 32 + 8 * 3)?;
        }
        25 => {
            binary(r)?;
            r.take(16 + 8)?;
        }
        28..=31 => {
            BoundedString::<63>::decode(r)?;
            r.take(if tag < 30 { 1 } else { 32 })?;
        }
        32 => {
            if binary(r)? {
                Option::<u64>::decode(r)?;
            } else {
                r.take(1)?;
                Option::<u128>::decode(r)?;
            }
            Option::<Hash>::decode(r)?;
            r.take(32)?;
        }
        33 => {
            r.take(32 + 32 + 16)?;
            Option::<Hash>::decode(r)?;
        }
        34 => {
            r.take(32 + 16)?;
        }
        35 => {
            r.take(32)?;
            Option::<Hash>::decode(r)?;
        }
        36 => {
            r.take(32 + 16 + 8)?;
            hybrid(r, caps, false)?;
        }
        37 => {
            r.take(32 + 16)?;
        }
        38 => {
            domain(r)?;
            r.take(32 + 8 + 16)?;
            hybrid(r, caps, true)?;
        }
        51 | 52 => {
            r.take(32 + 1216)?;
            hybrid(r, caps, false)?;
            r.take(32)?;
        }
        53 => read_provider_dispute(r, caps)?,
        // ContractDeploy and ContractCall stay disabled pending 08 §9.
        40 | 41 => return Err(Error::InvalidValue("disabled contract action")),
        _ => return Err(Error::UnknownEnumTag(tag)),
    }
    Ok(())
}

#[derive(Clone, Debug)]
pub(crate) struct Transfer {
    pub asset: Hash,
    pub outputs: Vec<(Hash, u128)>,
}

pub(crate) struct Actions {
    pub transfers: Vec<Transfer>,
    pub ordinary: Vec<Vec<u8>>,
    pub proposals: Vec<nacre_rules::Proposal>,
    pub bounties: Vec<BountyAction>,
    pub tags: Vec<u8>,
    pub memo: Vec<u8>,
    pub authority: Option<AuthorityAction>,
    pub native: Option<NativeAction>,
}

impl Actions {
    #[cfg(test)]
    pub fn read(r: &mut Reader<'_>, caps: AuthorityCaps) -> Result<Self, Error> {
        let actions = Self::prefix(r, caps)?;
        if r.remaining() != 0 {
            return Err(Error::TrailingBytes(r.remaining()));
        }
        Ok(actions)
    }

    #[cfg(test)]
    pub fn prefix(r: &mut Reader<'_>, caps: AuthorityCaps) -> Result<Self, Error> {
        let policy = AuthorityPolicy {
            caps,
            ..AuthorityPolicy::default()
        };
        Self::prefix_with_exam_attempts(r, policy, &mut ExamAttempts::default())
    }

    pub fn prefix_with_exam_attempts(
        r: &mut Reader<'_>,
        policy: AuthorityPolicy,
        attempts: &mut ExamAttempts,
    ) -> Result<Self, Error> {
        const OPENING_BYTES: usize = EXAM_POSTS * EXAM_POST_BYTES;
        let include_exam = |attempts: ExamAttempts, tag, bytes: usize| {
            attempts
                .include(
                    tag,
                    bytes as u64,
                    EXAM_POSTS as u64,
                    EXAM_POST_BYTES as u64,
                    OPENING_BYTES as u64,
                )
                .map_err(|_| Error::InvalidValue("exam attempts"))
        };
        let n = count(r, 64)?;
        if n == 0 {
            return Err(Error::InvalidValue("empty actions"));
        }
        let mut actions = Self {
            transfers: Vec::new(),
            proposals: Vec::new(),
            ordinary: Vec::new(),
            bounties: Vec::new(),
            tags: Vec::with_capacity(n),
            memo: Vec::new(),
            authority: None,
            native: None,
        };
        for _ in 0..n {
            r.require(1)?;
            let tag = r.remaining_bytes()[0];
            if n != 1 && matches!(tag,2..=8 | 42 | 43 | 53 | 55..=59) {
                return Err(Error::InvalidValue("sole action"));
            }
            actions.tags.push(tag);
            if matches!(tag, 2..=8) {
                actions.authority = Some(AuthorityAction::decode(r)?);
                continue;
            }
            r.take(1)?;
            match tag {
                0 => {
                    let to = Hash::decode(r)?;
                    actions.transfers.push(Transfer {
                        asset: Hash::decode(r)?,
                        outputs: vec![(to, u128::decode(r)?)],
                    });
                }
                1 => {
                    let asset = Hash::decode(r)?;
                    let mut outputs = Vec::new();
                    for _ in 0..count(r, 256)? {
                        outputs.push((Hash::decode(r)?, u128::decode(r)?));
                    }
                    actions.transfers.push(Transfer { asset, outputs });
                }
                50 => actions.proposals.push(nacre_rules::Proposal::decode(r)?),
                22 => actions
                    .bounties
                    .push(BountyAction::Open(BountyTerms::decode(r)?)),
                23 => actions.bounties.push(BountyAction::Reveal(
                    Hash::decode(r)?,
                    BountyTest::decode(r)?,
                )),
                24 => actions
                    .bounties
                    .push(BountyAction::Settle(Hash::decode(r)?)),
                42 => {
                    let key = Box::new(super::decode_public_key(r)?);
                    let limit = u128::decode(r)?;
                    actions.native = Some(NativeAction::MiningGrant { key, limit });
                }
                43 => actions.native = Some(NativeAction::MiningClose(Hash::decode(r)?)),
                // Of the former 58..255 range the safety profile enables only these.
                58 | 59 if policy.safety => {
                    let action = SafetyAction::read(tag, r)?;
                    actions.native = Some(NativeAction::Safety(Box::new(action)));
                }
                55 => {
                    let bytes = r.remaining_bytes();
                    match policy.training_version {
                        TrainingVersion::Prepared => frame_item_dispute(r)?,
                        TrainingVersion::Active => {
                            CompactFiling::read(r)?;
                        }
                    }
                    let length = bytes.len() - r.remaining();
                    actions.native = Some(NativeAction::Dispute(bytes[..length].to_vec()));
                }
                56 => {
                    *attempts = include_exam(*attempts, tag, 82)?;
                    let seal = ExamSeal::decode(r)?;
                    if seal.kind > 6 {
                        return Err(Error::InvalidValue("exam loss kind"));
                    }
                    actions.native = Some(NativeAction::Seal(seal));
                }
                57 => {
                    include_exam(*attempts, tag, 1)?;
                    let remaining = OPENING_BYTES - attempts.opening_bytes as usize;
                    let bytes = r.remaining_bytes();
                    let size = bytes.len().min(remaining.min(EXAM_POST_BYTES) - 1);
                    frame_exam_open_source(&bytes[..size])?;
                    let mut bounded = Reader::new(&bytes[..size]);
                    let open = ExamOpen::read(&mut bounded)?;
                    r.take(open.length - 1)?;
                    *attempts = include_exam(*attempts, tag, open.length)?;
                    actions.native = Some(NativeAction::Open(Box::new(open)));
                }
                _ => {
                    let bytes = r.remaining_bytes();
                    ordinary(tag, r, policy.caps)?;
                    actions
                        .ordinary
                        .push(bytes[..bytes.len() - r.remaining()].to_vec());
                }
            }
        }
        actions.memo = BoundedBytes::<256>::decode(r)?.into_inner();
        Ok(actions)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nacre_codec::Encode;

    #[test]
    fn opened_source_checks_combined_cap_before_second_uri() {
        let string = |out: &mut Vec<u8>, value: &str| {
            VarU64(value.len() as u64).encode(out);
            out.extend_from_slice(value.as_bytes());
        };
        let mut prefix = vec![1, 57];
        prefix.extend_from_slice(&[0; 97]); // seal, salt, base and kind
        let start = prefix.len();
        1u16.encode(&mut prefix);
        for field in ["test", &"a".repeat(2048), "1", "CC0-1.0"] {
            string(&mut prefix, field);
        }
        let remaining = 4096 - (prefix.len() - start) - 2; // second URI's length prefix
        let fixture = |license_uri_bytes| {
            let mut wire = prefix.clone();
            string(&mut wire, &"b".repeat(license_uri_bytes));
            wire.extend_from_slice(&[0; 96]); // three Source hashes
            string(&mut wire, "verbatim");
            for _ in 0..3 {
                1u16.encode(&mut wire);
                0u8.encode(&mut wire);
            }
            VarU64(160).encode(&mut wire);
            wire.extend_from_slice(&[0; 160 * 4 + 16 + 1]); // tokens, deposit, memo
            wire
        };
        let caps = AuthorityCaps::default();
        let exact = fixture(remaining - 96 - 9);
        assert!(Actions::read(&mut Reader::new(&exact), caps).is_ok());
        let oversized = fixture(2048);
        assert!(matches!(
            Actions::read(&mut Reader::new(&oversized), caps),
            Err(Error::UnexpectedEof { needed: 2048, remaining: left }) if left == remaining
        ));
    }

    /// ContractDeploy and ContractCall are rejected with their own reason, so
    /// local clients can report the disabled VM as unsupported (08 §9).
    #[test]
    fn vm_actions_stay_disabled() {
        let caps = AuthorityCaps::default();
        for tag in [40, 41] {
            let mut wire = vec![1, tag];
            wire.extend_from_slice(&[0; 64]);
            assert!(matches!(
                Actions::read(&mut Reader::new(&wire), caps),
                Err(Error::InvalidValue("disabled contract action"))
            ));
        }
        assert!(matches!(
            Actions::read(&mut Reader::new(&[1, 44, 0]), caps),
            Err(Error::UnknownEnumTag(44))
        ));
    }
}
