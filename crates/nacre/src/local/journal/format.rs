//! Journal record encoding and replay, including terminal grant records.

use std::io::{self, BufReader, BufWriter, Read, Seek, SeekFrom, Write};

use nacre_codec::{HashContext, Hasher};

use super::*;

const LEGACY_MAGIC: [u8; 8] = *b"NACJNL1\0";
const MAGIC: [u8; 8] = *b"NACJNL2\0";
const CHECKPOINT_HEADER_BYTES: u64 = 24;
const HEADER_BYTES: u64 = 16;
const CHECKSUM_BYTES: u64 = 32;
const PREFIX_BYTES: u64 = 1 + 32; // tag and grant ID
const ATTEMPT_BYTES: u64 = 32 + 32 + 16 + 16 + 8;
const ASSET_BYTES: u64 = 32 + 16;

const GRANT: u8 = 0;
const ATTEMPT: u8 = 1;
const SNAPSHOT: u8 = 2;
const CLOSE: u8 = 3;
const CLOSED_SNAPSHOT: u8 = 4;
const HOSTED_ATTEMPT: u8 = 5;

#[derive(Clone, Copy)]
pub(super) enum Record<'a> {
    Grant(GrantId),
    Attempt(GrantId, AttemptId, &'a Reservation),
    HostedAttempt(GrantId, GrantId, AttemptId, &'a Reservation),
    Snapshot(GrantId, &'a Grant),
    Close(GrantId),
    ClosedSnapshot(GrantId, &'a Budget),
}

fn attempt_len(value: &Reservation) -> Result<u64> {
    debit_len(&value.debit)?
        .checked_add(64)
        .ok_or(Error::Overflow)
}

fn debit_len(debit: &Debit) -> Result<u64> {
    let assets = u64::try_from(debit.assets.len()).map_err(|_| Error::Overflow)?;
    assets
        .checked_mul(ASSET_BYTES)
        .and_then(|bytes| bytes.checked_add(16 + 16 + 8))
        .ok_or(Error::Overflow)
}

impl Record<'_> {
    fn payload_len(self) -> Result<u64> {
        let body = match self {
            Self::Grant(_) | Self::Close(_) => 0,
            Self::Attempt(_, _, value) => attempt_len(value)?,
            Self::HostedAttempt(_, _, _, value) => {
                attempt_len(value)?.checked_add(32).ok_or(Error::Overflow)?
            }
            Self::ClosedSnapshot(_, used) => debit_len(&used.amounts)?
                .checked_add(4)
                .ok_or(Error::Overflow)?,
            Self::Snapshot(_, grant) => {
                grant.attempts.values().try_fold(4u64, |bytes, value| {
                    bytes
                        .checked_add(attempt_len(value)?)
                        .ok_or(Error::Overflow)
                })?
            }
        };
        PREFIX_BYTES.checked_add(body).ok_or(Error::Overflow)
    }

    pub(super) fn frame_len(self) -> Result<u64> {
        self.payload_len()?
            .checked_add(HEADER_BYTES + CHECKSUM_BYTES)
            .ok_or(Error::Overflow)
    }

    fn write(self, out: &mut impl Write) -> io::Result<()> {
        let (tag, id) = match self {
            Self::Grant(id) => (GRANT, id),
            Self::Attempt(id, ..) => (ATTEMPT, id),
            Self::HostedAttempt(id, ..) => (HOSTED_ATTEMPT, id),
            Self::Snapshot(id, _) => (SNAPSHOT, id),
            Self::Close(id) => (CLOSE, id),
            Self::ClosedSnapshot(id, _) => (CLOSED_SNAPSHOT, id),
        };
        out.write_all(&[tag])?;
        out.write_all(&id.0)?;
        match self {
            Self::Grant(_) | Self::Close(_) => Ok(()),
            Self::Attempt(_, attempt, value) => write_attempt(out, attempt, value),
            Self::HostedAttempt(_, host, attempt, value) => {
                out.write_all(&host.0)?;
                write_attempt(out, attempt, value)
            }
            Self::ClosedSnapshot(_, used) => {
                out.write_all(&used.requests.to_le_bytes())?;
                write_debit(out, &used.amounts)
            }
            Self::Snapshot(_, grant) => {
                out.write_all(&grant.used.requests.to_le_bytes())?;
                for (&attempt, value) in &grant.attempts {
                    write_attempt(out, attempt, value)?;
                }
                Ok(())
            }
        }
    }
}

fn write_attempt(out: &mut impl Write, attempt: AttemptId, value: &Reservation) -> io::Result<()> {
    out.write_all(&attempt.0)?;
    out.write_all(&value.effect.0)?;
    write_debit(out, &value.debit)
}

fn write_debit(out: &mut impl Write, debit: &Debit) -> io::Result<()> {
    out.write_all(&debit.fees.get().to_le_bytes())?;
    out.write_all(&debit.spend.get().to_le_bytes())?;
    out.write_all(&(debit.assets.len() as u64).to_le_bytes())?;
    for (&asset, &amount) in &debit.assets {
        out.write_all(&asset.get())?;
        out.write_all(&amount.to_le_bytes())?;
    }
    Ok(())
}

fn checksum() -> Hasher {
    let mut hasher = Hasher::new(HashContext::ApiObject);
    // Separate these checksums from canonical local object preimages.
    hasher.update(b"\0nacre local journal v1\0");
    hasher
}

struct CheckedWriter<'a, W> {
    out: &'a mut W,
    checksum: Hasher,
}

impl<W: Write> Write for CheckedWriter<'_, W> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let written = self.out.write(data)?;
        self.checksum.update(&data[..written]);
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.out.flush()
    }
}

pub(super) fn write_record(out: &mut impl Write, record: Record<'_>) -> Result<()> {
    let length = record.payload_len()?;
    let mut writer = CheckedWriter {
        out,
        checksum: checksum(),
    };
    writer.write_all(&length.to_le_bytes())?;
    writer.write_all(&(!length).to_le_bytes())?;
    record.write(&mut writer)?;
    writer.out.write_all(&writer.checksum.finalize())?;
    Ok(())
}

pub(super) fn append(out: &mut impl Write, record: Record<'_>) -> Result<()> {
    let mut out = BufWriter::new(out);
    write_record(&mut out, record)?;
    out.flush()?;
    Ok(())
}

pub(super) fn checkpoint(
    out: &mut (impl Write + Seek),
    grants: &BTreeMap<GrantId, Grant>,
    retiring: &BTreeSet<GrantId>,
) -> Result<()> {
    let mut out = BufWriter::new(out);
    out.write_all(&MAGIC)?;
    out.write_all(&[0; 16])?;
    for record in checkpoint_records(grants, retiring) {
        write_record(&mut out, record)?;
    }
    // The complete extent is published with the snapshots. A missing whole
    // frame is therefore detectable even if the remaining frames are valid.
    let checkpoint_end = out.stream_position()?;
    out.seek(SeekFrom::Start(MAGIC.len() as u64))?;
    // Repeat the extent so this header cannot look like a legacy frame,
    // which starts with a length and its bitwise complement.
    out.write_all(&checkpoint_end.to_le_bytes())?;
    out.write_all(&checkpoint_end.to_le_bytes())?;
    out.seek(SeekFrom::Start(checkpoint_end))?;
    Ok(())
}

fn checkpoint_records<'a>(
    grants: &'a BTreeMap<GrantId, Grant>,
    retiring: &'a BTreeSet<GrantId>,
) -> impl Iterator<Item = Record<'a>> {
    grants.iter().map(|(&id, grant)| {
        if grant.closed || retiring.contains(&id) {
            Record::ClosedSnapshot(id, &grant.used)
        } else {
            Record::Snapshot(id, grant)
        }
    })
}

#[cfg(windows)]
pub(super) fn checkpoint_len(
    grants: &BTreeMap<GrantId, Grant>,
    retiring: &BTreeSet<GrantId>,
) -> Result<u64> {
    checkpoint_records(grants, retiring).try_fold(CHECKPOINT_HEADER_BYTES, |bytes, record| {
        bytes
            .checked_add(record.frame_len()?)
            .ok_or(Error::Overflow)
    })
}

fn read<const N: usize>(input: &mut impl Read) -> Result<[u8; N]> {
    let mut bytes = [0; N];
    match input.read_exact(&mut bytes) {
        Ok(()) => Ok(bytes),
        Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => Err(Error::Corrupt),
        Err(error) => Err(error.into()),
    }
}

fn read_attempt(input: &mut io::Take<impl Read>) -> Result<(AttemptId, Reservation)> {
    let attempt = AttemptId(read(input)?);
    let effect = EffectId(read(input)?);
    let debit = read_debit(input)?;
    Ok((attempt, Reservation { effect, debit }))
}

fn replay_attempt(grant: &mut Grant, attempt: AttemptId, reservation: Reservation) -> Result<()> {
    if grant.closed || grant.attempts.contains_key(&attempt) {
        return Err(Error::Corrupt);
    }
    let used = grant
        .checked_usage(&reservation.debit, None)
        .map_err(|_| Error::Corrupt)?;
    grant.record(attempt, reservation, used);
    Ok(())
}

fn read_debit(input: &mut io::Take<impl Read>) -> Result<Debit> {
    let fees = BaseAmount::new(u128::from_le_bytes(read(input)?));
    let spend = BaseAmount::new(u128::from_le_bytes(read(input)?));
    let count = u64::from_le_bytes(read(input)?);
    if count > input.limit() / ASSET_BYTES {
        return Err(Error::Corrupt);
    }
    let mut assets = BTreeMap::new();
    for _ in 0..count {
        let asset = AssetId::new(read(input)?).ok_or(Error::Corrupt)?;
        let amount = u128::from_le_bytes(read(input)?);
        if amount == 0
            || assets
                .last_key_value()
                .is_some_and(|(&last, _)| last >= asset)
        {
            return Err(Error::Corrupt);
        }
        assets.insert(asset, amount);
    }
    Ok(Debit {
        fees,
        spend,
        assets,
    })
}

fn replay_record(
    input: &mut io::Take<impl Read>,
    grants: &mut BTreeMap<GrantId, Grant>,
    snapshot_prefix: bool,
) -> Result<bool> {
    let [tag] = read(input)?;
    let id = GrantId(read(input)?);
    match tag {
        ATTEMPT | HOSTED_ATTEMPT => {
            let host = (tag == HOSTED_ATTEMPT)
                .then(|| read(input).map(GrantId))
                .transpose()?;
            let (attempt, reservation) = read_attempt(input)?;
            if let Some(host) = host {
                replay_attempt(
                    grants.get_mut(&host).ok_or(Error::Corrupt)?,
                    attempt,
                    reservation.clone(),
                )?;
            }
            replay_attempt(
                grants.get_mut(&id).ok_or(Error::Corrupt)?,
                attempt,
                reservation,
            )?;
        }
        CLOSE => {
            let grant = grants.get_mut(&id).ok_or(Error::Corrupt)?;
            if grant.closed {
                return Err(Error::Corrupt);
            }
            grant.closed = true;
            grant.attempts.clear();
        }
        GRANT | SNAPSHOT | CLOSED_SNAPSHOT => {
            if grants.contains_key(&id) || (tag != GRANT && !snapshot_prefix) {
                return Err(Error::Corrupt);
            }
            let mut grant = Grant::default();
            if tag == SNAPSHOT {
                let count = u32::from_le_bytes(read(input)?);
                if u64::from(count) > input.limit() / ATTEMPT_BYTES {
                    return Err(Error::Corrupt);
                }
                for _ in 0..count {
                    let (attempt, reservation) = read_attempt(input)?;
                    replay_attempt(&mut grant, attempt, reservation)?;
                }
            } else if tag == CLOSED_SNAPSHOT {
                grant.used = Budget {
                    requests: u32::from_le_bytes(read(input)?),
                    amounts: read_debit(input)?,
                };
                if grant.used.requests == 0 && !grant.used.amounts.is_zero() {
                    return Err(Error::Corrupt);
                }
                grant.closed = true;
            }
            grants.insert(id, grant);
        }
        _ => return Err(Error::Corrupt),
    }
    Ok(matches!(tag, SNAPSHOT | CLOSED_SNAPSHOT))
}

pub(super) fn recover(log: &mut PrivateFile) -> Result<(BTreeMap<GrantId, Grant>, u64, u64)> {
    let size = file_len(log)?;
    recover_stream(log, size)
}

pub(super) fn recover_stream(
    log: &mut (impl Read + Seek),
    size: u64,
) -> Result<(BTreeMap<GrantId, Grant>, u64, u64)> {
    log.rewind()?;
    let mut input = BufReader::new(log);
    let (mut end, published_end) = match read(&mut input)? {
        LEGACY_MAGIC => (LEGACY_MAGIC.len() as u64, None),
        MAGIC => {
            let published_end = u64::from_le_bytes(read(&mut input)?);
            let repeated_end = u64::from_le_bytes(read(&mut input)?);
            if repeated_end != published_end
                || !(CHECKPOINT_HEADER_BYTES..=size).contains(&published_end)
            {
                return Err(Error::Corrupt);
            }
            (CHECKPOINT_HEADER_BYTES, Some(published_end))
        }
        _ => return Err(Error::Corrupt),
    };
    let mut grants = BTreeMap::new();
    let mut snapshot_end = end;
    while size - end >= HEADER_BYTES {
        let length_bytes = read(&mut input)?;
        let complement = read(&mut input)?;
        let length = u64::from_le_bytes(length_bytes);
        if u64::from_le_bytes(complement) != !length || length < PREFIX_BYTES {
            return Err(Error::Corrupt);
        }
        let frame = length
            .checked_add(HEADER_BYTES + CHECKSUM_BYTES)
            .ok_or(Error::Corrupt)?;
        if frame > size - end {
            if size - end > HEADER_BYTES
                && matches!(read::<1>(&mut input)?[0], SNAPSHOT | CLOSED_SNAPSHOT)
            {
                return Err(Error::Corrupt);
            }
            break;
        }

        let mut hash = checksum();
        hash.update(&length_bytes);
        hash.update(&complement);
        if io::copy(&mut (&mut input).take(length), &mut hash)? != length
            || read(&mut input)? != hash.finalize()
        {
            return Err(Error::Corrupt);
        }

        // Check the whole frame before decoding. The decoder only sees the
        // bounded payload and never allocates from a claimed record length.
        input.seek(SeekFrom::Start(end + HEADER_BYTES))?;
        let mut payload = (&mut input).take(length);
        let snapshot = replay_record(&mut payload, &mut grants, end == snapshot_end)?;
        if payload.limit() != 0
            || published_end.is_some_and(|boundary| {
                if end < boundary {
                    !snapshot || end + frame > boundary
                } else {
                    snapshot
                }
            })
        {
            return Err(Error::Corrupt);
        }
        input.seek_relative(CHECKSUM_BYTES as i64)?;
        end += frame;
        if snapshot {
            snapshot_end = end;
        }
    }
    if published_end.is_some_and(|boundary| snapshot_end != boundary) {
        return Err(Error::Corrupt);
    }
    Ok((grants, end, snapshot_end))
}

#[cfg(test)]
#[test]
fn versions_and_frame_widths_reject_overflow_and_partial_checkpoints() {
    let grant = GrantId([1; 32]);
    let record = Record::Grant(grant);
    let mut frame = Vec::new();
    write_record(&mut frame, record).unwrap();
    assert_eq!(
        (HEADER_BYTES, CHECKSUM_BYTES, CHECKPOINT_HEADER_BYTES),
        (16, 32, 24)
    );
    assert_eq!(
        frame.len() as u64,
        HEADER_BYTES + PREFIX_BYTES + CHECKSUM_BYTES
    );
    assert_eq!(&frame[..8], &PREFIX_BYTES.to_le_bytes());
    assert_eq!(&frame[8..16], &(!PREFIX_BYTES).to_le_bytes());

    let mut legacy = LEGACY_MAGIC.to_vec();
    legacy.extend_from_slice(&frame);
    let replay = |bytes: &[u8]| recover_stream(&mut io::Cursor::new(bytes), bytes.len() as u64);
    let (grants, end, checkpoint_end) = replay(&legacy).unwrap();
    assert!(grants.contains_key(&grant));
    assert_eq!((end, checkpoint_end), (legacy.len() as u64, 8));

    let mut current = io::Cursor::new(Vec::new());
    checkpoint(&mut current, &grants, &BTreeSet::new()).unwrap();
    let current = current.into_inner();
    assert_eq!(&current[..8], &MAGIC);
    assert_eq!(&current[8..16], &(current.len() as u64).to_le_bytes());
    assert_eq!(&current[8..16], &current[16..24]);
    let (reopened, end, checkpoint_end) = replay(&current).unwrap();
    assert!(reopened.contains_key(&grant));
    assert_eq!(
        (end, checkpoint_end),
        (current.len() as u64, current.len() as u64)
    );
    assert!(matches!(
        replay(&current[..current.len() - 1]),
        Err(Error::Corrupt)
    ));

    let mut overflowing = LEGACY_MAGIC.to_vec();
    overflowing.extend_from_slice(&u64::MAX.to_le_bytes());
    overflowing.extend_from_slice(&0_u64.to_le_bytes());
    assert!(matches!(replay(&overflowing), Err(Error::Corrupt)));
    let last = legacy.last_mut().unwrap();
    *last ^= 1;
    assert!(matches!(replay(&legacy), Err(Error::Corrupt)));
}
