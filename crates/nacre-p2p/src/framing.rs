//! A four-byte little-endian length and one bounded NBE message.

use crate::message::MAX_BODY;
use std::io::{self, Read, Write};

fn invalid_length() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid sidecar frame length")
}

/// Read exactly one frame. Check the prefix before reserving its body.
pub fn read_frame(reader: &mut impl Read) -> io::Result<Vec<u8>> {
    let mut prefix = [0; 4];
    reader.read_exact(&mut prefix)?;
    let length = u32::from_le_bytes(prefix) as usize;
    if !(1..=MAX_BODY).contains(&length) {
        return Err(invalid_length());
    }
    let mut body = Vec::new();
    body.try_reserve_exact(length)
        .map_err(|_| io::Error::other("sidecar frame allocation failed"))?;
    body.resize(length, 0);
    reader.read_exact(&mut body)?;
    Ok(body)
}

pub fn write_frame(writer: &mut impl Write, body: &[u8]) -> io::Result<()> {
    if !(1..=MAX_BODY).contains(&body.len()) {
        return Err(invalid_length());
    }
    writer.write_all(&(body.len() as u32).to_le_bytes())?;
    writer.write_all(body)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn little_endian_multiple_frames_and_limit() {
        let body = vec![7; MAX_BODY];
        let mut output = Vec::new();
        write_frame(&mut output, &[1, 2, 3]).unwrap();
        write_frame(&mut output, &body).unwrap();
        assert_eq!(&output[..7], &[3, 0, 0, 0, 1, 2, 3]);
        assert_eq!(&output[7..11], &[252, 255, 127, 0]);
        let mut input = Cursor::new(output);
        assert_eq!(read_frame(&mut input).unwrap(), [1, 2, 3]);
        assert_eq!(read_frame(&mut input).unwrap(), body);
        assert_eq!(
            read_frame(&mut input).unwrap_err().kind(),
            io::ErrorKind::UnexpectedEof
        );
    }

    struct Fragmented<R>(R);

    impl<R: Read> Read for Fragmented<R> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let length = buf.len().min(1);
            self.0.read(&mut buf[..length])
        }
    }

    #[test]
    fn split_prefix_and_body() {
        let mut wire = Vec::new();
        write_frame(&mut wire, &[1, 2, 3]).unwrap();
        write_frame(&mut wire, &[4, 5]).unwrap();
        let mut input = Fragmented(wire.as_slice());
        assert_eq!(read_frame(&mut input).unwrap(), [1, 2, 3]);
        assert_eq!(read_frame(&mut input).unwrap(), [4, 5]);
    }

    #[test]
    fn malformed_lengths_and_truncation() {
        for length in [0u32, MAX_BODY as u32 + 1, u32::MAX] {
            let mut input = Cursor::new(length.to_le_bytes());
            assert_eq!(
                read_frame(&mut input).unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
            assert_eq!(input.position(), 4);
        }
        for bytes in [&[1, 0][..], &[2, 0, 0, 0, 1][..]] {
            assert_eq!(
                read_frame(&mut Cursor::new(bytes)).unwrap_err().kind(),
                io::ErrorKind::UnexpectedEof
            );
        }
        let mut output = Vec::new();
        assert!(write_frame(&mut output, &[]).is_err());
        assert!(write_frame(&mut output, &vec![0; MAX_BODY + 1]).is_err());
        assert!(output.is_empty());
    }
}
