//! Cheap complete framing checks at the transport boundary where the
//! object grammar is available without the selected owner state.

use nacre_codec::{
    Decode, Error, Hash, ListProof, Reader, VarU64,
    exam::{
        SAFETY_DISPUTE_VERSION, SAFETY_ROWS, SafetyDispute, SafetyDrawReceipt, SafetyItem,
        TEXT_ROWS,
    },
};

use crate::gossip::{
    INLINE_DISPUTE_BYTES, Net, WireProfile, training_version, transaction_version, version,
};
use crate::sample::{COMPARISON_PAGE_ROWS, ComparisonPage, SAFETY_PAGE_VERSION, read_item};
use nacre_rules::trials::TrainingVersion;

const BAD: Error = Error::InvalidValue("inline object framing");
const STORED_ROWS: u64 = nacre_codec::exam::DRAW_ROWS as u64;
/// Founding comparison widths: 1552 rows under Pool policy 2 and 1008
/// under policy 3. Transport admits either; the owner checks the active
/// policy's width.
const FOUNDING_WIDTHS: [u64; 2] = [SAFETY_ROWS as u64, TEXT_ROWS as u64];
const F: u64 = 1 << 32;

pub(crate) fn check(kind: u8, bytes: &[u8]) -> Result<(), Error> {
    let mut r = Reader::new(bytes);
    match kind {
        5 => header(&mut r)?,
        6 => return body(&mut r),
        8 => match WireProfile::for_training(bytes)? {
            WireProfile::Safety => pledged_commitment(&mut r, true)?,
            _ => commitment(&mut r, training_version(bytes)?, true)?,
        },
        9 => {
            if WireProfile::for_training(bytes)? == WireProfile::Safety {
                pledged_reveal(&mut r)?;
            } else {
                reveal(&mut r, training_version(bytes)?)?;
            }
        }
        13 => {
            let format = transaction_version(&mut r)?;
            return tx_prefix(&mut r, format);
        }
        40 => {
            nacre_rules::Proposal::decode(&mut r)?;
        }
        70 => {
            let profile = WireProfile::for_dispute(bytes)?;
            return dispute_copy(
                bytes,
                profile.dispute_version(),
                INLINE_DISPUTE_BYTES as u64,
            );
        }
        _ => return Ok(()),
    }
    finish(&r)
}

fn dispute(r: &mut Reader<'_>, format: u16) -> Result<(Hash, u64, u64, ListProof), Error> {
    if format == SAFETY_DISPUTE_VERSION {
        let proof = SafetyDispute::decode(r)?;
        return Ok((
            proof.block,
            proof.item.comparison,
            proof.item.position,
            proof.path,
        ));
    }
    version(r, format)?;
    let block = Hash::decode(r)?;
    let (comparison, position) = if format == 2 {
        let (comparison, position, _, _) = read_item(r)?;
        (comparison, u64::from(position))
    } else {
        wide_item(r)?
    };
    Ok((block, comparison, position, ListProof::decode(r)?))
}

fn dispute_copy(bytes: &[u8], format: u16, cap: u64) -> Result<(), Error> {
    if bytes.len() as u64 > cap {
        return Err(BAD);
    }
    let mut r = Reader::new(bytes);
    dispute(&mut r, format)?;
    finish(&r)
}

pub(crate) fn check_recovered_dispute(bytes: &[u8]) -> Result<(), Error> {
    let profile = WireProfile::for_dispute(bytes)?;
    dispute_copy(bytes, profile.dispute_version(), profile.dispute_limit())
}

pub(crate) fn check_historical(
    kind: u8,
    genesis: Hash,
    original: Net,
    policy: WireProfile,
    bytes: &[u8],
) -> Result<(), Error> {
    let mut r = Reader::new(bytes);
    let block = policy as u16;
    let tx = policy.tx_version();
    let proof = policy.dispute_version();
    let check_net = |r: &mut Reader<'_>| {
        if Net::decode(r)? != original {
            return Err(Error::InvalidValue("historical object domain"));
        }
        Ok(())
    };
    match kind {
        5 | 6 | 8 | 9 => {
            version(&mut r, block)?;
            if kind != 6 {
                check_net(&mut r)?;
                if kind == 5 && Hash::decode(&mut r)? != genesis {
                    return Err(Error::InvalidValue("historical header genesis"));
                }
            }
            check(kind, bytes)
        }
        13 | 14 | 55 | 67 => {
            if kind == 55 {
                version(&mut r, proof)?;
            }
            if matches!(kind, 55 | 67) {
                version(&mut r, proof)?;
                r.take(32)?;
            }
            if kind != 14 {
                version(&mut r, tx)?;
            }
            let prefix = r.remaining_bytes();
            version(&mut r, tx)?;
            check_net(&mut r)?;
            tx_prefix(&mut Reader::new(prefix), tx)
        }
        31 => {
            if policy == WireProfile::Safety {
                return SafetyDrawReceipt::decode_exact(bytes).map(drop);
            }
            version(&mut r, tx)?;
            r.take(64)?;
            if policy == WireProfile::Active {
                version(&mut r, 2)?;
                let scale = u32::decode(&mut r)?;
                let levels = count(&mut r, u64::MAX, 1)?;
                if scale > nacre_rules::outcome::MAX_SCALE
                    || (scale != 0 && !scale.is_power_of_two())
                    || levels < nacre_rules::outcome::INITIAL_FAMILIES
                    || r.take(levels as usize)?.iter().any(|&level| level > 7)
                {
                    return Err(BAD);
                }
            }
            nacre_codec::exam::decode_draw_rows(&mut r)?;
            finish(&r)
        }
        56 => {
            version(&mut r, block)?;
            r.take(32)?;
            let headers = count(&mut r, 128, 591)?;
            if headers == 0 {
                return Err(BAD);
            }
            for index in 0..headers {
                let mut prefix = Reader::new(r.remaining_bytes());
                let historical = WireProfile::for_training(prefix.remaining_bytes())?;
                prefix.take(2)?;
                let net = Net::decode(&mut prefix)?;
                if net.network != original.network
                    || Hash::decode(&mut prefix)? != genesis
                    || (index + 1 == headers && (net != original || historical != policy))
                {
                    return Err(BAD);
                }
                header(&mut r)?;
            }
            finish(&r)
        }
        70 => dispute_copy(bytes, proof, policy.dispute_limit()),
        71 => {
            version(&mut r, 1)?;
            r.take(32)?;
            let length = count(&mut r, crate::transfer::PART_BYTES as u64, 1)?;
            if length == 0 {
                return Err(BAD);
            }
            r.take(length as usize)?;
            ListProof::decode(&mut r)?;
            finish(&r)
        }
        72 => {
            if policy == WireProfile::Safety {
                return safety_page(bytes, None).map(drop);
            }
            version(&mut r, tx)?;
            if policy == WireProfile::Active {
                comparison_page(&mut r)?;
                finish(&r)?;
            }
            Ok(())
        }
        _ => Err(BAD),
    }
}

fn comparison_page(r: &mut Reader<'_>) -> Result<(), Error> {
    let block = Hash::decode(r)?;
    r.take(96)?; // draw and endpoints
    let offset = u64::decode(r)?;
    let first = u64::decode(r)?;
    let rows = count(r, 31, 34 + 39 + 19)?;
    if rows == 0 {
        return Err(BAD);
    }
    let mut previous: Option<(u64, ListProof)> = None;
    for i in 0..rows {
        let (target, comparison, position, path) = dispute(r, 3)?;
        if target != block
            || first.checked_add(i) != Some(position)
            || (comparison != 0 && offset.checked_add(1) != Some(comparison))
            || (comparison == 0 && (offset != 0 || path.count() != STORED_ROWS))
            || previous.as_ref().is_some_and(|(previous_comparison, p)| {
                *previous_comparison != comparison
                    || p.count() != path.count()
                    || p.index().checked_add(1) != Some(path.index())
            })
        {
            return Err(BAD);
        }
        previous = Some((comparison, path));
    }
    Ok(())
}

fn safety_page(bytes: &[u8], query: Option<&crate::Find>) -> Result<(Hash, u64), Error> {
    if bytes.len() as u64 > crate::sample::SAFETY_PAGE_BYTES {
        return Err(BAD);
    }
    let mut r = Reader::new(bytes);
    version(&mut r, SAFETY_PAGE_VERSION)?;
    let block = Hash::decode(&mut r)?;
    r.take(96)?;
    let offset = u64::decode(&mut r)?;
    let first = u64::decode(&mut r)?;
    let count = count(
        &mut r,
        COMPARISON_PAGE_ROWS,
        SafetyDispute::MIN_ENCODED_LEN as u64,
    )?;
    if count == 0 {
        return Err(BAD);
    }
    let mut rows = Vec::new();
    for _ in 0..count {
        rows.push(dispute(&mut r, SAFETY_DISPUTE_VERSION)?);
    }
    finish(&r)?;
    // The first founding width under which the page is consistent.
    let index = FOUNDING_WIDTHS
        .into_iter()
        .find_map(|width| safety_page_rows(block, offset, first, &rows, width, query).ok())
        .ok_or(BAD)?;
    Ok((block, index))
}

/// The rows of one founding comparison page of `width` rows, and the flat
/// index of its first row.
fn safety_page_rows(
    block: Hash,
    offset: u64,
    first: u64,
    rows: &[(Hash, u64, u64, ListProof)],
    width: u64,
    query: Option<&crate::Find>,
) -> Result<u64, Error> {
    let count = rows.len() as u64;
    let index = offset
        .checked_mul(width)
        .and_then(|base| base.checked_add(first))
        .ok_or(BAD)?;
    let selector = query.copied().unwrap_or(crate::Find {
        request: 0,
        kind: 72,
        anchor: block,
        key: if count == 1 {
            crate::sample::SINGLE_ROW_KEY
        } else {
            [0; 32]
        },
        index,
    });
    let mut previous = None;
    for (i, (target, comparison, position, path)) in (0..).zip(rows) {
        let (target, comparison, position) = (*target, *comparison, *position);
        if i == 0 {
            let expected = ComparisonPage::for_find(selector, width, path.count())?;
            if (offset, first, count) != (expected.offset, expected.first, expected.count) {
                return Err(BAD);
            }
        }
        if target != block
            || position != first + i
            || index.checked_add(i) != Some(path.index())
            || (comparison != 0 && offset.checked_add(1) != Some(comparison))
            || (comparison == 0 && (offset != 0 || path.count() != width))
            || previous.is_some_and(|first| first != (comparison, path.count()))
        {
            return Err(BAD);
        }
        previous = Some((comparison, path.count()));
    }
    Ok(index)
}

pub(crate) fn check_proof_selector(
    query: &crate::Find,
    policy: WireProfile,
    bytes: &[u8],
) -> Result<(), Error> {
    let mut r = Reader::new(bytes);
    let (target, index) = match query.kind {
        70 => {
            if bytes.len() as u64 > policy.dispute_limit() {
                return Err(BAD);
            }
            let (block, _, _, path) = dispute(&mut r, policy.dispute_version())?;
            finish(&r)?;
            (block, path.index())
        }
        71 => {
            version(&mut r, 1)?;
            let block = Hash::decode(&mut r)?;
            let length = count(&mut r, crate::transfer::PART_BYTES as u64, 1)?;
            if length == 0 {
                return Err(BAD);
            }
            r.take(length as usize)?;
            let path = ListProof::decode(&mut r)?;
            finish(&r)?;
            (block, path.index())
        }
        72 if policy == WireProfile::Safety => safety_page(bytes, Some(query))?,
        72 if policy == WireProfile::Active => {
            version(&mut r, 2)?;
            let block = Hash::decode(&mut r)?;
            r.take(112)?; // draw, endpoints, offset and first
            let rows = count(&mut r, 31, 34 + 39 + 19)?;
            if rows == 0 || (query.key == crate::locator::SINGLE_ROW_KEY && rows != 1) {
                return Err(BAD);
            }
            let (_, _, _, path) = dispute(&mut r, 3)?;
            (block, path.index())
        }
        _ => return Err(BAD),
    };
    if target != query.anchor || index != query.index {
        return Err(Error::InvalidValue("proof locator binding"));
    }
    Ok(())
}

fn finish(r: &Reader<'_>) -> Result<(), Error> {
    if r.remaining() != 0 {
        return Err(Error::TrailingBytes(r.remaining()));
    }
    Ok(())
}

pub(crate) fn header(r: &mut Reader<'_>) -> Result<(), Error> {
    let profile = WireProfile::for_training(r.remaining_bytes())?;
    let fixed_rows: &[u64] = match profile {
        WireProfile::Prepared => &[STORED_ROWS],
        WireProfile::Active => &[],
        WireProfile::Safety => &FOUNDING_WIDTHS,
    };
    r.take(2)?;
    r.take(320)?;
    let transactions = u32::decode(r)?;
    r.take(96)?;
    let rows = u64::decode(r)?;
    r.take(88)?;
    let package_bytes = u64::decode(r)?;
    r.take(32)?;
    let bond = u128::decode(r)?;
    let proof = bool::decode(r)?;
    if transactions > 65_536
        || (!fixed_rows.is_empty() && !fixed_rows.iter().any(|&width| rows.is_multiple_of(width)))
        || package_bytes == 0
        || proof != (bond != 0)
        || if proof {
            rows == 0
        } else {
            profile == WireProfile::Prepared && rows > STORED_ROWS
        }
    {
        return Err(BAD);
    }
    if proof {
        r.take(32)?;
        if u8::decode(r)? != 0 {
            return Err(BAD);
        }
        r.take(3373)?;
    }
    r.take(16)?;
    Ok(())
}

fn count(r: &mut Reader<'_>, maximum: u64, min_width: u64) -> Result<u64, Error> {
    let n = VarU64::decode(r)?.0;
    if n > maximum || n > r.remaining() as u64 / min_width {
        return Err(BAD);
    }
    Ok(n)
}

fn authority(r: &mut Reader<'_>) -> Result<(), Error> {
    let n = count(r, 131_072, 1)?;
    let bytes = r.take(n as usize)?;
    if n < 5 || !bytes.starts_with(&[1, 0]) {
        return Err(BAD);
    }
    Ok(())
}

fn layer(r: &mut Reader<'_>) -> Result<Option<u32>, Error> {
    match u8::decode(r)? {
        0 => Ok(Some(u32::decode(r)?)),
        1 => Ok(None),
        _ => Err(BAD),
    }
}

fn change(r: &mut Reader<'_>, standalone: bool) -> Result<u8, Error> {
    let tag = u8::decode(r)?;
    match tag {
        0 | 1 | 2 | 4 => {
            layer(r)?;
            r.take(4)?;
        }
        3 => {}
        5 => {
            r.take(4)?;
        }
        6 => {
            let axis = u8::decode(r)?;
            let target = if bool::decode(r)? {
                Some(layer(r)?)
            } else {
                None
            };
            let valid = match axis {
                0 => target.is_none(),
                1 => target.is_some(),
                2 | 3 => matches!(target, Some(Some(layer)) if layer % 4 != 3),
                4..=10 => {
                    matches!(target, Some(None))
                        || matches!(target, Some(Some(layer)) if layer % 4 == 3)
                }
                _ => false,
            };
            if standalone && !valid {
                return Err(BAD);
            }
            r.take(4)?;
        }
        _ => return Err(BAD),
    }
    Ok(tag)
}

fn declaration(r: &mut Reader<'_>, standalone: bool, allow_empty: bool) -> Result<(), Error> {
    version(r, 2)?;
    let rebase = bool::decode(r)?;
    r.take(8)?;
    let changes = count(r, u64::MAX, 1)?;
    let mut release = false;
    let mut activating = false;
    let mut neutral = false;
    for index in 0..changes {
        let tag = change(r, standalone)?;
        if !standalone {
            continue;
        }
        if index == 0 {
            release = tag == 0;
        }
        let writes = matches!(tag, 1..=3 | 6);
        if release != (tag == 0) || activating && writes || rebase && !writes {
            return Err(BAD);
        }
        activating |= matches!(tag, 4 | 5);
        neutral |= writes;
    }
    let uses = count(r, u64::MAX, 27)?;
    let mut previous = None;
    let mut destinations = 0;
    for _ in 0..uses {
        let start = r.remaining_bytes();
        let mode = u8::decode(r)?;
        if standalone {
            if mode > 1 || rebase && mode == 0 {
                return Err(BAD);
            }
            destinations += u64::from(mode);
        }
        r.take(8)?;
        Option::<u32>::decode(r)?;
        let axes = count(r, 3, 8)?;
        if axes == 0 {
            return Err(BAD);
        }
        for _ in 0..axes {
            let lo = u32::decode(r)?;
            let hi = u32::decode(r)?;
            if standalone && lo >= hi {
                return Err(BAD);
            }
        }
        r.take(8)?;
        let entry = &start[..start.len() - r.remaining()];
        if previous.is_some_and(|last| last >= entry) {
            return Err(BAD);
        }
        previous = Some(entry);
    }
    if standalone
        && destinations == 0
        && (uses != 0 || (changes == 0 && !allow_empty) || neutral || rebase)
    {
        return Err(BAD);
    }
    Ok(())
}

fn commitment(r: &mut Reader<'_>, policy: TrainingVersion, standalone: bool) -> Result<(), Error> {
    nacre_rules::admission::CommitmentCore::decode_prefix_for(r, policy, |r| {
        declaration(r, standalone, false)
    })?;
    authority(r)?;
    if bool::decode(r)? {
        authority(r)?;
    }
    Ok(())
}

fn pledged_commitment(r: &mut Reader<'_>, standalone: bool) -> Result<(), Error> {
    let core = nacre_rules::PledgedCore::decode_prefix(r, |r| declaration(r, standalone, true))?;
    authority(r)?;
    let sponsored = bool::decode(r)?;
    if sponsored != (core.author != core.payer) {
        return Err(BAD);
    }
    if sponsored {
        authority(r)?;
    }
    authority(r)
}

fn reveal(r: &mut Reader<'_>, policy: TrainingVersion) -> Result<(), Error> {
    nacre_rules::trials::RevealCore::decode_for(r, policy)?;
    authority(r)
}

fn pledged_reveal(r: &mut Reader<'_>) -> Result<(), Error> {
    nacre_rules::trials::RevealCore::decode_pledged(r)?;
    authority(r)
}

fn tx_prefix(r: &mut Reader<'_>, format: u16) -> Result<(), Error> {
    // The owner checks the action and authorization grammars in context.
    version(r, format)?;
    r.require(106)?;
    r.take(50)?;
    let signer = u8::decode(r)?;
    match signer {
        0 | 2 => {}
        1 => {
            r.take(4)?;
        }
        _ => return Err(BAD),
    }
    if bool::decode(r)? {
        return Ok(());
    }
    r.take(48)?;
    if bool::decode(r)? {
        return Ok(());
    }
    let actions = count(r, 64, 1)?;
    if actions == 0 {
        return Err(BAD);
    }
    match u8::decode(r)? {
        55 if format >= 2 => {
            if actions != 1 {
                return Err(BAD);
            }
            version(r, 1)?;
            r.take(64)?;
            ListProof::decode(r)?;
        }
        58 | 59 if format == 3 && actions == 1 && signer == 0 => {}
        0..=39 | 42..=57 => {}
        _ => return Err(BAD),
    }
    Ok(())
}

fn body(r: &mut Reader<'_>) -> Result<(), Error> {
    let profile = WireProfile::for_training(r.remaining_bytes())?;
    let founding = profile == WireProfile::Safety;
    let wide = profile != WireProfile::Prepared;
    r.take(2)?;
    // Fixed core, empty declaration, minimum counted authority and sponsor tag.
    let registrations = count(r, u64::MAX, 244 + 13 + 6 + 1)?;
    for _ in 0..registrations {
        // The owner decides eligibility for each framed registration.
        match profile {
            WireProfile::Prepared => commitment(r, TrainingVersion::Prepared, false)?,
            WireProfile::Active => commitment(r, TrainingVersion::Active, false)?,
            WireProfile::Safety => pledged_commitment(r, false)?,
        }
    }
    let transactions = count(r, 65_536, 12)?;
    if transactions != 0 {
        // The transaction owner delimits and checks the signed records.
        let format = profile.tx_version();
        version(r, format)?;
        return tx_prefix(r, format);
    }
    let transition = Option::<Hash>::decode(r)?.is_some();
    let improvement = bool::decode(r)?;
    if transition && (improvement || registrations != 0) {
        return Err(BAD);
    }
    let comparisons = if improvement {
        improvement_edits(r, profile)?
    } else {
        0
    };
    let comparisons = if founding && bool::decode(r)? {
        if transition || improvement || improvement_edits(r, profile)? != 1 {
            return Err(BAD);
        }
        1
    } else {
        comparisons
    };
    let rows = count(r, u64::MAX, if wide { 39 } else { 33 })?;
    let minimum_width = if founding {
        TEXT_ROWS as u64
    } else {
        STORED_ROWS
    };
    // Transport can infer framing from the number of openings. The owner
    // must independently derive the row count from the frozen schedule,
    // and a founding width from the active Pool policy.
    let width = match (transition, comparisons, rows) {
        (_, 0, 0) => minimum_width,
        (true, 0, rows)
            if rows == minimum_width || (founding && FOUNDING_WIDTHS.contains(&rows)) =>
        {
            rows
        }
        (false, n, rows) if n != 0 && rows.is_multiple_of(n) && rows / n >= minimum_width => {
            rows / n
        }
        _ => return Err(BAD),
    };
    if (founding && !FOUNDING_WIDTHS.contains(&width))
        || (!wide && (width != STORED_ROWS || r.remaining() as u64 > rows / STORED_ROWS * 70_984))
    {
        return Err(BAD);
    }
    for i in 0..rows {
        let (comparison, position) = match profile {
            WireProfile::Prepared => {
                let (comparison, position, _, _) = read_item(r)?;
                (comparison, u64::from(position))
            }
            WireProfile::Active => wide_item(r)?,
            WireProfile::Safety => {
                let item = SafetyItem::decode(r)?;
                (item.comparison, item.position)
            }
        };
        if position != i % width || comparison != if transition { 0 } else { i / width + 1 } {
            return Err(BAD);
        }
    }
    if founding && bool::decode(r)? {
        if transition {
            return Err(BAD);
        }
        // Coverage page: model, from, manifest_bytes, chunk_count and
        // chunk_bytes. The supplement's share of package_bytes fits u64.
        r.take(32 + 8)?;
        let manifest_bytes = u64::decode(r)?;
        r.take(8)?;
        if manifest_bytes.checked_add(u64::decode(r)?).is_none() {
            return Err(BAD);
        }
    }
    finish(r)
}

fn improvement_edits(r: &mut Reader<'_>, profile: WireProfile) -> Result<u64, Error> {
    r.take(184)?;
    version(r, 1)?;
    let segments = count(r, 1024, 32)?;
    if segments == 0 {
        return Err(BAD);
    }
    r.take(segments as usize * 32 + 32)?;
    let comparisons = count(r, u64::MAX, 287)?;
    if comparisons == 0 {
        return Err(BAD);
    }
    for _ in 0..comparisons {
        match profile {
            WireProfile::Prepared => reveal(r, TrainingVersion::Prepared)?,
            WireProfile::Active => reveal(r, TrainingVersion::Active)?,
            WireProfile::Safety => pledged_reveal(r)?,
        }
        r.take(56)?;
    }
    Ok(comparisons)
}

fn wide_item(r: &mut Reader<'_>) -> Result<(u64, u64), Error> {
    let comparison = u64::decode(r)?;
    let position = u64::decode(r)?;
    let kind = u8::decode(r)?;
    r.take(4)?; // ordinal
    if (position < STORED_ROWS && kind > 24) || (position >= STORED_ROWS && kind != 25) {
        return Err(BAD);
    }
    let checks = match kind {
        9 | 15 => 1,
        16 => 2,
        _ => 0,
    };
    for _ in 0..2 {
        let value = u64::decode(r)?;
        let maximum = if kind < 7 { 128 * 525 * F } else { F };
        if value > maximum
            || (kind >= 17 && !matches!(value, 0 | F))
            || VarU64::decode(r)?.0 != checks
        {
            return Err(BAD);
        }
        for _ in 0..checks {
            let check = u64::decode(r)?;
            if check > F || (kind != 9 && !matches!(check, 0 | F)) {
                return Err(BAD);
            }
        }
    }
    if kind >= 17 {
        let max = if kind == 25 { 128 * 126 } else { 64 };
        for _ in 0..2 {
            let ids = count(r, max, 4)?;
            if ids == 0 {
                return Err(BAD);
            }
            for _ in 0..ids {
                if u32::decode(r)? >= 154_880 {
                    return Err(BAD);
                }
            }
        }
    }
    Ok((comparison, position))
}
