//! Reassemble one replay input from separately stored, exact owner copies.
use super::{
    BlockHeader, BlockInput, Decode, Failure, Hash, HashContext, MAX_STAGED_PAYLOADS, Result,
    Rules, archive,
    body::{Body, BodyBounds, Improvement, PackageLimits, PackageStream},
    policy1::{
        ranges::PackageRanges,
        row::{ContextualBody, RowLayout},
    },
    require,
};
use crate::{BlockVersion, HeaderEnvelope};
use nacre_rules::{admission::RegistrationStart, capacity::WireLimits, trials::RevealCore};
use nacre_store::Manifest;
use std::{
    collections::{BTreeMap, btree_map::Entry},
    io::{self, Read},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Object {
    Header(Hash),
    Body(Hash),
    Payload(Hash),
    /// The target Manifest of a coverage page, under the page model.
    Manifest(Hash),
    /// One Chunk record of a page supplement, under its digest. Only the
    /// raw field enters the digest, so its reader checks the copy.
    Chunk(Hash),
}

/// Read from the start of each copy through EOF. The caller supplies bounds
/// from the selected parent and opens each requested typed ID independently.
/// The returned input still needs node replay before it can earn work.
/// Without the parent model a coverage page supplement stays pending; see
/// [`read_against`].
pub(super) fn read<R: Read>(
    id: Hash,
    rules: &Rules,
    starts: &BTreeMap<u64, RegistrationStart>,
    bounds: BodyBounds,
    open: impl FnMut(Object) -> io::Result<R>,
) -> Result<BlockInput> {
    read_against(id, rules, starts, bounds, || Err(Failure::Pending), open)
}

/// [`read`] with the parent's model: a BlockBody 8 coverage page rebuilds
/// its supplement from the target Manifest and Chunk owner copies.
pub(super) fn read_against<R: Read>(
    id: Hash,
    rules: &Rules,
    starts: &BTreeMap<u64, RegistrationStart>,
    bounds: BodyBounds,
    parent: impl FnOnce() -> Result<Manifest>,
    mut open: impl FnMut(Object) -> io::Result<R>,
) -> Result<BlockInput> {
    let header_limit = rules
        .order
        .get("HeaderBytes")
        .min(BlockHeader::MAX_ENCODED_LEN as u64);
    let (header_bytes, _) = read_copy(&mut open, Object::Header(id), header_limit, header_limit)?;
    let envelope = package_header(&header_bytes, rules)?;
    let header = envelope.fields();
    let live = bounds.live;
    let landing = bounds.landing;
    let body_limit = live.body.min(u128::from(u64::MAX - 1)) as u64;
    let (body_bytes, body_length) = read_copy(
        &mut open,
        Object::Body(header.body_id),
        body_limit,
        header.package_bytes.min(archive::BLOCK_BYTES),
    )?;
    Body::check_copy_length(body_length, header, live, envelope.version())?;
    envelope.check_body_prefix(&body_bytes)?;
    let mut input = BlockInput {
        header: header_bytes,
        body: body_bytes,
        payloads: BTreeMap::new(),
    };
    let (decoded, _) = Body::scan_framed(&input.body, header, rules, starts, bounds, |_| Ok(()))?;
    let openings = decoded
        .improvement
        .iter()
        .flat_map(|improvement| &improvement.edits)
        .map(|edit| &edit.opening);
    let limits = if decoded.improvement.is_some() {
        landing.expect("checked landing")
    } else {
        live
    };
    let owner_limit = limits.payload.min(u128::from(u64::MAX - 1)) as u64;
    input.payloads = read_payloads(
        &mut open,
        openings,
        owner_limit,
        MAX_STAGED_PAYLOADS,
        archive::BLOCK_BYTES - body_length,
    )?;
    if let Some(page) = decoded.coverage {
        let staged = input
            .payloads
            .values()
            .map(|raw| raw.len() as u64)
            .sum::<u64>();
        let room = (archive::BLOCK_BYTES - body_length).saturating_sub(staged);
        let supplement = assemble_supplement(&page, &parent()?, live, room, |object, limit| {
            read_copy(&mut open, object, limit, limit).map(|(bytes, _)| bytes)
        })?;
        insert_supplement(&mut input.payloads, &page, supplement)?;
    }
    input.check_supplied_with(header, live, limits, || {
        check_parts(
            &input,
            header,
            PackageLimits::new(limits, live),
            decoded.improvement.as_ref(),
            decoded.coverage.as_ref(),
        )
    })?;
    Ok(input)
}

/// Rebuild the supplement of `page` from its Manifest and Chunk owner
/// copies, bounded by one live PayloadBudget and the remaining record room.
fn assemble_supplement(
    page: &super::coverage::Page,
    parent: &Manifest,
    live: WireLimits,
    room: u64,
    mut copy: impl FnMut(Object, u64) -> Result<Vec<u8>>,
) -> Result<Vec<u8>> {
    let budget = live.payload.min(u128::from(room)) as u64;
    super::coverage::assemble_supplement(page, parent, budget, |context, id, limit| {
        let object = match context {
            HashContext::Manifest => Object::Manifest(id),
            _ => Object::Chunk(id),
        };
        copy(object, limit)
    })
}

/// Carry a rebuilt supplement in the input under the page model, beside the
/// edit payloads, as a retained record does.
fn insert_supplement(
    payloads: &mut BTreeMap<Hash, Vec<u8>>,
    page: &super::coverage::Page,
    supplement: Vec<u8>,
) -> Result<()> {
    require(
        payloads.insert(page.model, supplement).is_none(),
        "page supplement key",
    )
}

fn package_header(bytes: &[u8], rules: &Rules) -> Result<HeaderEnvelope> {
    if rules.order.is_founding() {
        return Ok(HeaderEnvelope::decode_bounded(bytes, &rules.order)?);
    }
    let prepared = BlockHeader::decode_with(bytes, &rules.order)?;
    Ok(HeaderEnvelope::new(BlockVersion::Prepared, prepared))
}

pub(super) fn check_parts(
    input: &BlockInput,
    header: &BlockHeader,
    limits: PackageLimits,
    improvement: Option<&Improvement<'_>>,
    coverage: Option<&super::coverage::Page>,
) -> Result<u64> {
    // A coverage page's supplement is carried under its target model ID.
    let supplement = match coverage {
        Some(page) => Some(
            input
                .payloads
                .get(&page.model)
                .map(Vec::as_slice)
                .ok_or(Failure::Pending)?,
        ),
        None => None,
    };
    let package = PackageStream::with_supplement(
        &input.body,
        improvement
            .into_iter()
            .flat_map(|u| &u.edits)
            .map(|edit| &edit.opening),
        |id| input.payloads.get(id).map(Vec::as_slice),
        supplement,
        limits,
        header.encoded_len(),
        Some(header.package_bytes),
    )?;
    Ok(package
        .write_to(&mut io::sink(), Some(header.part_root))?
        .parts)
}

/// Verify an already admitted body under the selected grammar and frozen
/// layout before requesting detached copies. The returned ranges borrow the
/// exact owner bytes and are bound to the advertised part root.
pub(super) fn contextual_ranges<'a>(
    body: &'a [u8],
    header: &HeaderEnvelope,
    rules: &Rules,
    starts: &BTreeMap<u64, RegistrationStart>,
    bounds: BodyBounds,
    layout: Option<RowLayout<'_>>,
    lookup: impl FnMut(&Hash) -> Option<&'a [u8]>,
) -> Result<PackageRanges<'a>> {
    let live = bounds.live;
    let landing = bounds.landing;
    let framed = ContextualBody::read(body, header, rules, starts, bounds)?;
    for row in framed.rows(layout)? {
        row?;
    }
    let limits = if framed.prefix.improvement.is_some() {
        landing.expect("checked landing")
    } else {
        live
    };
    let header = header.fields();
    PackageStream::new(
        body,
        framed
            .prefix
            .improvement
            .iter()
            .flat_map(|u| &u.edits)
            .map(|edit| &edit.opening),
        lookup,
        limits,
        header.encoded_len(),
        Some(header.package_bytes),
    )?
    .into_verified_ranges(header.part_root)
}

fn read_payloads<'a, R: Read>(
    open: &mut impl FnMut(Object) -> io::Result<R>,
    openings: impl Iterator<Item = &'a RevealCore>,
    owner_limit: u64,
    max_count: u64,
    room: u64,
) -> Result<BTreeMap<Hash, Vec<u8>>> {
    let mut verified = BTreeMap::new();
    let mut payloads = BTreeMap::new();
    let mut used = 0u128;
    for opening in openings {
        let count_fits = (verified.len() as u64) < max_count;
        match verified.entry(opening.payload) {
            Entry::Occupied(entry) => {
                require(*entry.get() == opening.length, "signed payload length")?;
            }
            Entry::Vacant(entry) => {
                used += u128::from(opening.length);
                // Keep checking owners after the record fills, without
                // retaining bytes the record cannot hold.
                let fits = count_fits && used <= u128::from(room);
                let retain = if fits { opening.length } else { 0 };
                let (raw, length) =
                    read_copy(open, Object::Payload(opening.payload), owner_limit, retain)?;
                require(length == opening.length, "signed payload length")?;
                entry.insert(length);
                if fits {
                    payloads.insert(opening.payload, raw);
                }
            }
        }
    }

    if verified.len() as u64 > max_count {
        return Err(Failure::StagingCapacity("distinct payload count"));
    }
    if used > u128::from(room) {
        return Err(Failure::StagingCapacity("body and distinct payload bytes"));
    }
    Ok(payloads)
}

/// Authenticate one complete owner. Retain at most the requested prefix,
/// streaming the rest up to one byte beyond the independent wire limit.
fn read_copy<R: Read>(
    open: &mut impl FnMut(Object) -> io::Result<R>,
    object: Object,
    limit: u64,
    retain: u64,
) -> Result<(Vec<u8>, u64)> {
    let (context, id) = object.key();
    let mut reader = open(object).map_err(copy_error)?;
    let mut bytes = Vec::new();
    let retain = retain.min(limit);
    if let Object::Chunk(_) = object {
        // The whole record is retained; its reader checks the field digest.
        reader
            .take(limit + 1)
            .read_to_end(&mut bytes)
            .map_err(copy_error)?;
        check_copy(bytes.len() as u128, u128::from(limit), || true)?;
        let length = bytes.len() as u64;
        return Ok((bytes, length));
    }
    reader
        .by_ref()
        .take(retain)
        .read_to_end(&mut bytes)
        .map_err(copy_error)?;
    let prefix = bytes.len() as u64;
    let (digest, length) = if prefix == retain {
        let suffix = reader.take(limit - prefix + 1);
        nacre_codec::h_reader(context, bytes.as_slice().chain(suffix)).map_err(copy_error)?
    } else {
        (super::h(context, &bytes), prefix)
    };
    check_copy(u128::from(length), u128::from(limit), || digest == id)?;
    Ok((bytes, length))
}

pub(super) fn check_copy(
    length: u128,
    allowance: u128,
    matches_digest: impl FnOnce() -> bool,
) -> Result<()> {
    if length > allowance || !matches_digest() {
        return Err(Failure::Pending);
    }
    Ok(())
}

fn copy_error(error: io::Error) -> Failure {
    match error.kind() {
        io::ErrorKind::NotFound | io::ErrorKind::UnexpectedEof => Failure::Pending,
        _ => Failure::Io(error),
    }
}

impl Object {
    pub(super) fn key(self) -> (HashContext, Hash) {
        match self {
            Self::Header(id) => (HashContext::BlockHeader, id),
            Self::Body(id) => (HashContext::BlockBody, id),
            Self::Payload(id) => (HashContext::EditPayload, id),
            Self::Manifest(id) => (HashContext::Manifest, id),
            Self::Chunk(id) => (HashContext::Chunk, id),
        }
    }

    /// Whether the owner ID is the digest of the whole copy. A Chunk
    /// record's ID covers only its raw field.
    fn whole_digest(self) -> bool {
        !matches!(self, Self::Chunk(_))
    }
}

pub(super) struct Copies<'a, F> {
    open: F,
    read_bytes: &'a mut u64,
    retained_bytes: u64,
    scratch_bytes: u64,
}

impl<'a, F, R: Read> Copies<'a, F>
where
    F: FnMut(Object) -> io::Result<R>,
{
    pub(super) fn new(
        open: F,
        read_bytes: &'a mut u64,
        retained_bytes: u64,
        scratch_bytes: u64,
    ) -> Self {
        Self {
            open,
            read_bytes,
            retained_bytes,
            scratch_bytes,
        }
    }

    pub(super) fn header(&mut self, id: Hash, rules: &Rules) -> Result<(HeaderEnvelope, Vec<u8>)> {
        let limit = rules
            .order
            .get("HeaderBytes")
            .min(BlockHeader::MAX_ENCODED_LEN as u64);
        let (bytes, _) = self.copy(Object::Header(id), limit, limit)?;
        let header = package_header(&bytes, rules)?;
        Ok((header, bytes))
    }

    /// `transition` says the checked parent schedules an outcome at this
    /// height. Only then may the body carry its commitment, which replay
    /// confirms. A transition has no detached payloads.
    /// Without the parent model a coverage page supplement stays pending.
    pub(super) fn package(
        &mut self,
        envelope: &HeaderEnvelope,
        header_bytes: Vec<u8>,
        rules: &Rules,
        starts: &BTreeMap<u64, RegistrationStart>,
        bounds: BodyBounds,
        transition: bool,
    ) -> Result<BlockInput> {
        self.package_against(
            envelope,
            header_bytes,
            rules,
            starts,
            bounds,
            transition,
            || Err(Failure::Pending),
        )
    }

    /// [`Self::package`] where a BlockBody 8 coverage page reads its
    /// supplement owners against the parent model `parent` returns.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn package_against(
        &mut self,
        envelope: &HeaderEnvelope,
        header_bytes: Vec<u8>,
        rules: &Rules,
        starts: &BTreeMap<u64, RegistrationStart>,
        bounds: BodyBounds,
        transition: bool,
        parent: impl FnOnce() -> Result<Manifest>,
    ) -> Result<BlockInput> {
        let header = envelope.fields();
        let live = bounds.live;
        let landing = bounds.landing;
        let body_limit = live.body.min(u128::from(u64::MAX - 1)) as u64;
        let (body, length) = self.copy(
            Object::Body(header.body_id),
            body_limit,
            header.package_bytes.min(archive::BLOCK_BYTES),
        )?;
        Body::check_copy_length(length, header, live, envelope.version())?;
        envelope.check_body_prefix(&body)?;
        if length > archive::BLOCK_BYTES {
            return Err(Failure::StagingCapacity("body bytes"));
        }
        let mut input = BlockInput {
            header: header_bytes,
            body,
            payloads: BTreeMap::new(),
        };
        let (decoded, _) =
            Body::scan_framed(&input.body, header, rules, starts, bounds, |_| Ok(()))?;
        if decoded.transition.is_some() && !transition {
            return Err(Failure::Unsupported);
        }
        let openings = decoded
            .improvement
            .iter()
            .flat_map(|improvement| &improvement.edits)
            .map(|edit| &edit.opening);
        let mut distinct = BTreeMap::new();
        let mut staged = input.body.len() as u128;
        for opening in openings.clone() {
            let count = distinct.len() as u64;
            if let Entry::Vacant(entry) = distinct.entry(opening.payload) {
                staged += u128::from(opening.length);
                check_staging(count + 1, staged)?;
                entry.insert(());
            }
        }

        let limits = if decoded.improvement.is_some() {
            landing.expect("checked landing")
        } else {
            live
        };
        let owner_limit = limits.payload.min(u128::from(u64::MAX)) as u64;
        for opening in openings {
            let raw = match input.payloads.entry(opening.payload) {
                Entry::Occupied(entry) => entry.into_mut(),
                Entry::Vacant(entry) => {
                    // Hash the full owner independently of the aggregate limit.
                    // Retain at most the signed prefix until the length matches.
                    let (bytes, length) = self.copy(
                        Object::Payload(opening.payload),
                        owner_limit,
                        opening.length,
                    )?;
                    require(length == opening.length, "signed payload length")?;
                    entry.insert(bytes)
                }
            };
            require(raw.len() as u64 == opening.length, "signed payload length")?;
        }
        if let Some(page) = decoded.coverage {
            let room = u64::try_from(staged)
                .ok()
                .and_then(|staged| archive::BLOCK_BYTES.checked_sub(staged))
                .unwrap_or(0);
            let supplement =
                assemble_supplement(&page, &parent()?, live, room, |object, limit| {
                    self.copy(object, limit, limit).map(|(bytes, _)| bytes)
                })?;
            insert_supplement(&mut input.payloads, &page, supplement)?;
        }
        // 06 splits the package into 1 MiB raw parts. The shared writer keeps
        // one part buffer even when the package repeats a detached object.
        let part_bytes = header.package_bytes.min(1_048_576);
        if part_bytes > self.scratch_bytes {
            return Err(Failure::StagingCapacity("package scratch bytes"));
        }
        input.check_supplied_with(header, live, limits, || {
            check_parts(
                &input,
                header,
                PackageLimits::new(limits, live),
                decoded.improvement.as_ref(),
                decoded.coverage.as_ref(),
            )
        })?;
        Ok(input)
    }

    /// Consume the exact owner through EOF, retaining only its required prefix.
    /// Each successful EOF probe spends one byte of read allowance.
    fn copy(&mut self, object: Object, limit: u64, prefix: u64) -> Result<(Vec<u8>, u64)> {
        let exhausted = || Failure::StagingCapacity("package read bytes");
        if *self.read_bytes == 0 {
            return Err(exhausted());
        }
        let mut reader = (self.open)(object).map_err(copy_error)?;
        let (context, id) = object.key();
        let mut digest = nacre_codec::Hasher::new(context);
        let mut length = 0u64;
        let mut bytes = Vec::new();
        let retain = usize::try_from(self.retained_bytes.min(prefix)).unwrap_or(usize::MAX);
        let mut buffer = [0; 8192];
        loop {
            let request = (*self.read_bytes)
                .min((limit - length).saturating_add(1))
                .min(buffer.len() as u64) as usize;
            if request == 0 {
                return Err(exhausted());
            }
            // A cut copy is incomplete. Other native causes stay typed.
            let count = reader.read(&mut buffer[..request]).map_err(|error| {
                if error.kind() == io::ErrorKind::Interrupted {
                    Failure::Pending
                } else {
                    copy_error(error)
                }
            })?;
            *self.read_bytes -= count.max(1) as u64;
            if count == 0 {
                break;
            }
            let Some(end) = length.checked_add(count as u64).filter(|&end| end <= limit) else {
                return Err(Failure::Pending);
            };
            digest.update(&buffer[..count]);
            let keep = (prefix.saturating_sub(length)).min(count as u64) as usize;
            let size = bytes
                .len()
                .checked_add(keep)
                .filter(|&size| size <= retain)
                .ok_or(Failure::StagingCapacity("package retained bytes"))?;
            if size > bytes.capacity() {
                let capacity = size.max(bytes.capacity().saturating_mul(2)).min(retain);
                bytes
                    .try_reserve_exact(capacity - bytes.len())
                    .map_err(|_| Failure::StagingCapacity("package retained bytes"))?;
            }
            bytes.extend_from_slice(&buffer[..keep]);
            length = end;
        }
        if object.whole_digest() && digest.finalize() != id {
            return Err(Failure::Pending);
        }
        self.retained_bytes -= bytes.len() as u64;
        Ok((bytes.into_boxed_slice().into_vec(), length))
    }
}

/// Read one package through the metered child-assembly copies without limits.
#[cfg(test)]
pub(super) fn read_copies<R: Read>(
    id: Hash,
    rules: &Rules,
    starts: &BTreeMap<u64, RegistrationStart>,
    bounds: BodyBounds,
    open: impl FnMut(Object) -> io::Result<R>,
) -> Result<BlockInput> {
    let mut read_bytes = u64::MAX;
    let mut copies = Copies::new(open, &mut read_bytes, u64::MAX, u64::MAX);
    let (header, bytes) = copies.header(id, rules)?;
    copies.package(&header, bytes, rules, starts, bounds, false)
}

pub(super) fn check_staging(count: u64, body_and_payloads: u128) -> Result<()> {
    if count > MAX_STAGED_PAYLOADS {
        return Err(Failure::StagingCapacity("distinct payload count"));
    }
    if body_and_payloads > u128::from(archive::BLOCK_BYTES) {
        return Err(Failure::StagingCapacity("body and distinct payload bytes"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use nacre_rules::trials::TrainingContext;
    use std::cell::Cell;

    fn opening(raw: &[u8]) -> RevealCore {
        RevealCore {
            context: TrainingContext {
                net: (4, 0),
                anchor: [0; 32],
                start: 1,
                trial: 0,
            },
            commit: [0; 32],
            author: [0; 32],
            draw: [0; 32],
            salt: [0; 32],
            payload: super::super::h(HashContext::EditPayload, raw),
            length: raw.len() as u64,
            signals: 0,
        }
    }

    #[test]
    fn each_supplied_payload_copy_has_the_same_allowance() {
        use super::super::body::PackageStream;
        use nacre_rules::capacity::WireLimits;

        let raw = b"abcd";
        let mut row = opening(raw);
        row.length = 3;
        let rows = [row];
        for allowance in [5, 4, 3] {
            let direct = PackageStream::new(
                b"b",
                rows.iter(),
                |_| Some(raw),
                WireLimits {
                    body: 100,
                    payload: u128::from(allowance),
                    block: 1000,
                },
                1,
                Some(4),
            );
            let owner = read_payloads(&mut |_| Ok(raw.as_slice()), rows.iter(), allowance, 64, 100);
            if allowance == 3 {
                assert!(matches!(direct, Err(Failure::Pending)));
                assert!(matches!(owner, Err(Failure::Pending)));
            } else {
                assert!(matches!(
                    direct,
                    Err(Failure::Invalid("signed payload length"))
                ));
                assert!(matches!(
                    owner,
                    Err(Failure::Invalid("signed payload length"))
                ));
            }
        }
    }

    /// A landing keeps the minimum PayloadBudget frozen at its trial for
    /// its edit payloads while a listed page's supplement gets one live
    /// PayloadBudget, which alone extends BlockBytes. The frozen limits
    /// alone refuse the same package.
    #[test]
    fn page_supplement_keeps_the_live_allowance_beside_landing_edits() {
        let (body, payload, supplement) = (&b"b"[..], &b"abcd"[..], &[7u8; 6][..]);
        let rows = [opening(payload)];
        let header_bytes = 3;
        let package = (body.len() + payload.len() + supplement.len()) as u64;
        // HeaderBytes 3, frozen data limit 4 bytes, live 6.
        let landing = WireLimits {
            body: 1,
            payload: 4,
            block: 8,
        };
        let live = WireLimits {
            payload: 6,
            block: 10,
            ..landing
        };
        let stream = |limits, raw: &[u8], supplement| {
            PackageStream::with_supplement(
                body,
                rows.iter(),
                |_| Some(raw),
                Some(supplement),
                limits,
                header_bytes,
                Some(package),
            )
            .map(|_| ())
        };
        assert!(matches!(
            stream(PackageLimits::from(landing), payload, supplement),
            Err(Failure::Invalid("page supplement budget"))
        ));
        let limits = PackageLimits::new(landing, live);
        assert!(stream(limits, payload, supplement).is_ok());
        assert!(matches!(
            stream(limits, payload, &[7; 7]),
            Err(Failure::Invalid("page supplement budget"))
        ));
        // The edits still fit the frozen limit, and the total fits the
        // landing BlockBytes plus the page allowance only.
        let mut wide = rows;
        wide[0] = opening(b"abcde");
        assert!(matches!(
            PackageStream::with_supplement(
                body,
                wide.iter(),
                |_| Some(b"abcde".as_slice()),
                Some(supplement),
                limits,
                header_bytes,
                None,
            )
            .map(|_| ()),
            Err(Failure::Invalid("detached payload limit"))
        ));
        let short = PackageLimits::new(
            WireLimits {
                block: 7,
                ..landing
            },
            live,
        );
        assert!(matches!(
            stream(short, payload, supplement),
            Err(Failure::Invalid("block bytes"))
        ));
        // Without a page the extension does not apply.
        assert!(matches!(
            PackageStream::with_supplement(
                body,
                rows.iter(),
                |_| Some(payload),
                None,
                limits,
                header_bytes + 1,
                None,
            )
            .map(|_| ()),
            Err(Failure::Invalid("block bytes"))
        ));
    }

    /// Supplied copies of a landing with a page: the edit payloads within
    /// the frozen limit and the supplement within one live PayloadBudget.
    #[test]
    fn supplied_page_copy_keeps_the_live_allowance() {
        let edit = b"abcd".to_vec();
        let model = [0x51; 32];
        let edit_id = super::super::h(HashContext::EditPayload, &edit);
        let input = |supplement: usize| BlockInput {
            header: vec![0; 3],
            body: vec![8, 0],
            payloads: BTreeMap::from([(edit_id, edit.clone()), (model, vec![7; supplement])]),
        };
        let header = BlockHeader {
            item_count: crate::wire::ROWS_PER_COMPARISON,
            ..super::super::archive::tests::header()
        };
        let landing = WireLimits {
            body: 2,
            payload: 4,
            block: 9,
        };
        let live = WireLimits {
            payload: 6,
            block: 11,
            ..landing
        };
        let supplied = |supplement, live| {
            input(supplement).check_supplied_with(&header, live, landing, || Ok(()))
        };
        // Frozen limits for both streams refuse the 6-byte supplement.
        assert!(matches!(supplied(6, landing), Err(Failure::Pending)));
        assert!(supplied(6, live).is_ok());
        assert!(matches!(supplied(7, live), Err(Failure::Pending)));
    }

    /// Supplied copies of a founding landing: one payload per accepted
    /// edit at either founding width, plus the coverage supplement.
    #[test]
    fn supplied_founding_copies_take_one_payload_per_comparison() {
        let limits = WireLimits {
            body: 2,
            payload: 1 << 20,
            block: 1 << 21,
        };
        for rows in [1008, 1552] {
            for edits in 1..=4u8 {
                let mut payloads: BTreeMap<_, _> = (0..edits)
                    .map(|edit| {
                        let bytes = vec![edit; 4];
                        (super::super::h(HashContext::EditPayload, &bytes), bytes)
                    })
                    .collect();
                let header = BlockHeader {
                    item_count: rows * u64::from(edits),
                    ..super::super::archive::tests::header()
                };
                let input = |payloads: &BTreeMap<_, _>| BlockInput {
                    header: vec![0; 3],
                    body: vec![8, 0],
                    payloads: payloads.clone(),
                };
                let supplied = |input: BlockInput| {
                    input.check_supplied_with(&header, limits, limits, || Ok(()))
                };
                assert!(supplied(input(&payloads)).is_ok(), "{rows} x {edits}");
                // With the coverage supplement's model copy.
                payloads.insert([0x51; 32], vec![7; 6]);
                assert!(supplied(input(&payloads)).is_ok(), "{rows} x {edits}");
                // One copy more than the comparisons and the page allow.
                payloads.insert([0x52; 32], vec![7; 6]);
                if rows == 1008 {
                    assert!(matches!(supplied(input(&payloads)), Err(Failure::Pending)));
                }
            }
        }
    }

    #[test]
    fn over_limit_copy_skips_digest_check() {
        let large_copy = vec![0; 1 << 20];
        assert!(matches!(
            check_copy(large_copy.len() as u128, 3, || {
                panic!("an oversized copy must be refused before checking its digest")
            }),
            Err(Failure::Pending)
        ));
    }

    #[test]
    fn authenticates_distinct_and_repeated_lengths_before_staging_refusal() {
        let first = opening(b"abcd");
        let second = opening(b"efgh");
        let reads = Cell::new(0);
        let mut open = |object| {
            reads.set(reads.get() + 1);
            if object == Object::Payload(first.payload) {
                Ok(&b"abcd"[..])
            } else {
                assert_eq!(object, Object::Payload(second.payload));
                Ok(&b"efgh"[..])
            }
        };
        let wrong = RevealCore {
            length: 3,
            ..second
        };
        for (count, room) in [(1, 8), (2, 6)] {
            for (openings, expected_reads) in [
                ([first, wrong, second], 2),
                ([first, second, wrong], 2),
                ([second, wrong, first], 1),
            ] {
                assert!(matches!(
                    read_payloads(&mut open, openings.iter(), 8, count, room),
                    Err(Failure::Invalid("signed payload length"))
                ));
                assert_eq!(reads.replace(0), expected_reads);
            }
        }

        let valid = [first, second, first];
        assert!(matches!(
            read_payloads(&mut open, valid.iter(), 8, 1, 8),
            Err(Failure::StagingCapacity("distinct payload count"))
        ));
        assert_eq!(reads.replace(0), 2);
        for room in [7, 8, 9] {
            let result = read_payloads(&mut open, valid.iter(), 8, 2, room);
            if room == 7 {
                assert!(matches!(
                    result,
                    Err(Failure::StagingCapacity("body and distinct payload bytes"))
                ));
            } else {
                assert_eq!(
                    result.unwrap(),
                    BTreeMap::from([
                        (first.payload, b"abcd".to_vec()),
                        (second.payload, b"efgh".to_vec())
                    ])
                );
            }
            assert_eq!(reads.replace(0), 2);
        }
    }

    #[test]
    fn payload_shortage_and_native_io_precede_staging_refusal() {
        struct FailRead;
        impl Read for FailRead {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                Err(io::Error::from_raw_os_error(5))
            }
        }

        let opening = opening(b"abcd");
        let openings = [opening];
        for incomplete in [&b"abc"[..], &b"abcd!"[..]] {
            let mut open = |_| Ok(incomplete);
            assert!(matches!(
                read_payloads(&mut open, openings.iter(), 8, 0, 0),
                Err(Failure::Pending)
            ));
        }
        let mut missing = |_| Err::<&[u8], _>(io::ErrorKind::NotFound.into());
        assert!(matches!(
            read_payloads(&mut missing, openings.iter(), 8, 0, 0),
            Err(Failure::Pending)
        ));
        let mut open_error = |_| Err::<&[u8], _>(io::Error::from_raw_os_error(5));
        assert!(matches!(
            read_payloads(&mut open_error, openings.iter(), 8, 0, 0),
            Err(Failure::Io(error)) if error.raw_os_error() == Some(5)
        ));
        let mut suffix_error = |_| Ok(b"abcd".as_slice().chain(FailRead));
        assert!(matches!(
            read_payloads(&mut suffix_error, openings.iter(), 8, 1, 4),
            Err(Failure::Io(error)) if error.raw_os_error() == Some(5)
        ));
    }
}
