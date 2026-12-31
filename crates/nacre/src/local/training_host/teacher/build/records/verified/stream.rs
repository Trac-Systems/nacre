use crate::local::Verification as Verify;
use std::io::{self, BufRead, Read};

use flate2::{Crc, Decompress, FlushDecompress, Status};

use super::super::checked::{BLOCK, as_io, io_code};
use super::{Budget, Code, Codec, Decoded, Digest, Resources, Sha256};

enum Member {
    Gzip { decoder: Decompress, crc: Crc },
    Bzip2(bzip2::Decompress),
}

pub(super) struct Stream<'a, R> {
    input: R,
    codec: Codec,
    budget: Budget<'a>,
    resources: &'a Resources,
    member: Option<Member>,
    members: u64,
    consumed: u64,
    start: u64,
    member_output: u64,
    emitted: u64,
    hash: Sha256,
    utf8_tail: [u8; 4],
    tail_len: usize,
}

impl<'a, R: BufRead> Stream<'a, R> {
    pub(super) fn new(
        input: R,
        codec: Codec,
        budget: Budget<'a>,
        resources: &'a Resources,
    ) -> Self {
        Self {
            input,
            codec,
            budget,
            resources,
            member: None,
            members: 0,
            consumed: 0,
            start: 0,
            member_output: 0,
            emitted: 0,
            hash: Sha256::new(),
            utf8_tail: [0; 4],
            tail_len: 0,
        }
    }

    pub(super) fn result(self) -> Decoded {
        Decoded {
            members: self.members,
            bytes: self.emitted,
            hash: self.hash.finalize().into(),
        }
    }

    fn exact(&mut self, mut bytes: &mut [u8]) -> Result<(), Code> {
        while !bytes.is_empty() {
            self.resources.check(0)?;
            let raw = self.input.fill_buf().map_err(io_code)?;
            if raw.is_empty() {
                return Err(Verify::CompressedEnd.refuse());
            }
            let n = raw.len().min(bytes.len());
            bytes[..n].copy_from_slice(&raw[..n]);
            self.consume(n)?;
            bytes = &mut bytes[n..];
        }
        Ok(())
    }

    fn consume(&mut self, bytes: usize) -> Result<(), Code> {
        self.consumed = self
            .consumed
            .checked_add(bytes as u64)
            .ok_or(Code::TooLarge)?;
        self.input.consume(bytes);
        Ok(())
    }

    fn update(&mut self, bytes: &[u8]) -> Result<(), Code> {
        self.budget.charge(bytes.len() as u64)?;
        self.emitted = self
            .emitted
            .checked_add(bytes.len() as u64)
            .ok_or(Code::TooLarge)?;
        self.hash.update(bytes);
        self.utf8(bytes)
    }

    fn utf8(&mut self, mut bytes: &[u8]) -> Result<(), Code> {
        while self.tail_len != 0 && !bytes.is_empty() {
            self.utf8_tail[self.tail_len] = bytes[0];
            self.tail_len += 1;
            bytes = &bytes[1..];
            match std::str::from_utf8(&self.utf8_tail[..self.tail_len]) {
                Ok(_) => self.tail_len = 0,
                Err(error) if error.error_len().is_none() => {}
                Err(_) => return Err(Verify::Utf8Tail.refuse()),
            }
        }
        if let Err(error) = std::str::from_utf8(bytes) {
            if error.error_len().is_some() {
                return Err(Verify::DecodedUtf8.refuse());
            }
            let tail = &bytes[error.valid_up_to()..];
            self.utf8_tail[..tail.len()].copy_from_slice(tail);
            self.tail_len = tail.len();
        }
        Ok(())
    }

    fn gzip_header(&mut self) -> Result<(), Code> {
        let mut header = [0; 10];
        self.exact(&mut header)?;
        let flags = header[3];
        if header[..3] != [0x1f, 0x8b, 8] || flags & 0xe0 != 0 {
            return Err(Verify::GzipHeader.refuse());
        }
        let mut crc = Crc::new();
        crc.update(&header);
        if flags & 4 != 0 {
            let mut size = [0; 2];
            self.exact(&mut size)?;
            crc.update(&size);
            let mut remaining = usize::from(u16::from_le_bytes(size));
            let mut scratch = [0; 256];
            while remaining != 0 {
                let n = remaining.min(scratch.len());
                self.exact(&mut scratch[..n])?;
                crc.update(&scratch[..n]);
                remaining -= n;
            }
        }
        for flag in [8, 16] {
            if flags & flag == 0 {
                continue;
            }
            loop {
                self.resources.check(0)?;
                let raw = self.input.fill_buf().map_err(io_code)?;
                if raw.is_empty() {
                    return Err(Verify::GzipTerminator.refuse());
                }
                let end = raw.iter().position(|byte| *byte == 0);
                let bytes = end.map_or(raw.len(), |index| index + 1);
                crc.update(&raw[..bytes]);
                self.consume(bytes)?;
                if end.is_some() {
                    break;
                }
            }
        }
        if flags & 2 != 0 {
            let mut expected = [0; 2];
            self.exact(&mut expected)?;
            if crc.sum() as u16 != u16::from_le_bytes(expected) {
                return Err(Verify::GzipCrc.refuse());
            }
        }
        Ok(())
    }

    fn gzip_trailer(&mut self, crc: &Crc) -> Result<(), Code> {
        let mut raw = [0; 8];
        self.exact(&mut raw)?;
        let [checksum, size] = raw.as_chunks::<4>().0 else {
            unreachable!()
        };
        if u32::from_le_bytes(*checksum) != crc.sum()
            || u32::from_le_bytes(*size) != self.member_output as u32
        {
            return Err(Verify::GzipTrailer.refuse());
        }
        Ok(())
    }

    fn start_member(&mut self) -> Result<bool, Code> {
        if self.input.fill_buf().map_err(io_code)?.is_empty() {
            if self.members == 0 {
                return Err(Verify::Member.refuse());
            }
            return Ok(false);
        }
        self.start = self.consumed;
        self.member_output = 0;
        match self.codec {
            Codec::Gzip => {
                self.gzip_header()?;
                // Reserve the DEFLATE window and backend state before construction.
                self.resources.check(64 * 1024)?;
                self.member = Some(Member::Gzip {
                    decoder: Decompress::new(false),
                    crc: Crc::new(),
                });
            }
            Codec::Bzip2 => {
                let mut header = [0; 4];
                self.exact(&mut header)?;
                let [b'B', b'Z', b'h', digit @ b'1'..=b'9'] = header else {
                    return Err(Verify::BzipHeader.refuse());
                };
                // Small mode uses a 16-bit and a packed 4-bit array per block.
                self.resources
                    .check(250_000 * u128::from(digit - b'0') + 64 * 1024)?;
                let mut decoder = bzip2::Decompress::new(true);
                let status = decoder.decompress(&header, &mut [0]).map_err(bzip_error)?;
                if status != bzip2::Status::Ok || decoder.total_in() != 4 {
                    return Err(Verify::BzipInit.refuse());
                }
                self.member = Some(Member::Bzip2(decoder));
            }
            Codec::Unknown => return Err(Code::Unsupported),
            Codec::None => unreachable!(),
        }
        Ok(true)
    }

    fn decode(&mut self, bytes: &mut [u8]) -> Result<usize, Code> {
        self.resources.check(0)?;
        let cap = self.budget.allowance().max(1).min(BLOCK as u64);
        let size = bytes.len().min(cap as usize);
        let bytes = &mut bytes[..size];
        if self.codec == Codec::None {
            let count = self.input.read(bytes).map_err(io_code)?;
            self.update(&bytes[..count])?;
            return Ok(count);
        }
        loop {
            self.resources.check(0)?;
            if self.member.is_none() && !self.start_member()? {
                return Ok(0);
            }
            let raw = self.input.fill_buf().map_err(io_code)?;
            let member = self.member.as_mut().expect("active member");
            let (used, made, finished) = match member {
                Member::Gzip { decoder, crc } => {
                    let before_in = decoder.total_in();
                    let before_out = decoder.total_out();
                    let result = decoder
                        .decompress(raw, bytes, FlushDecompress::None)
                        .map_err(|_| Verify::Deflate.refuse())?;
                    let used = usize::try_from(decoder.total_in() - before_in)
                        .map_err(|_| Code::TooLarge)?;
                    let made = usize::try_from(decoder.total_out() - before_out)
                        .map_err(|_| Code::TooLarge)?;
                    crc.update(&bytes[..made]);
                    (used, made, result == Status::StreamEnd)
                }
                Member::Bzip2(decoder) => {
                    let before_in = decoder.total_in();
                    let before_out = decoder.total_out();
                    let status = decoder.decompress(raw, bytes).map_err(bzip_error)?;
                    if status == bzip2::Status::MemNeeded {
                        return Err(Code::LimitExceeded);
                    }
                    // The backend verifies both CRCs and stops at the member's
                    // last byte, leaving any subsequent header in the input.
                    let used = usize::try_from(decoder.total_in() - before_in)
                        .map_err(|_| Code::TooLarge)?;
                    let made = usize::try_from(decoder.total_out() - before_out)
                        .map_err(|_| Code::TooLarge)?;
                    (used, made, status == bzip2::Status::StreamEnd)
                }
            };
            self.consume(used)?;
            self.update(&bytes[..made])?;
            self.member_output = self
                .member_output
                .checked_add(made as u64)
                .ok_or(Code::TooLarge)?;
            if finished {
                match self.member.take().expect("active member") {
                    Member::Gzip { crc, .. } => self.gzip_trailer(&crc)?,
                    Member::Bzip2(_) => {}
                }
                self.budget
                    .ratio(self.consumed - self.start, self.member_output)?;
                self.members = self.members.checked_add(1).ok_or(Code::TooLarge)?;
            } else if used == 0 && made == 0 {
                return Err(Verify::DecodeProgress.refuse());
            }
            if made != 0 {
                return Ok(made);
            }
        }
    }
}

fn bzip_error(error: bzip2::Error) -> Code {
    match error {
        bzip2::Error::Data | bzip2::Error::DataMagic => Verify::BzipData.refuse(),
        bzip2::Error::Sequence | bzip2::Error::Param => Code::Unavailable,
    }
}

impl<R: BufRead> Read for Stream<'_, R> {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        if bytes.is_empty() {
            return Ok(0);
        }
        let n = self.decode(bytes).map_err(as_io)?;
        if n == 0 && self.tail_len != 0 {
            return Err(as_io(Verify::Utf8End.refuse()));
        }
        Ok(n)
    }
}
