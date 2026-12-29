//! Exact positioned I/O on an independently opened synchronous handle.

use std::{fs::File, io, os::windows::fs::FileExt, sync::Mutex};

/// Bytes transferred before the first I/O error, with the original OS error.
#[derive(Debug)]
pub struct TransferError {
    pub transferred: usize,
    pub error: io::Error,
}

impl From<TransferError> for io::Error {
    fn from(error: TransferError) -> Self {
        error.error
    }
}

impl std::fmt::Display for TransferError {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(out, "{} after {} bytes", self.error, self.transferred)
    }
}

impl std::error::Error for TransferError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.error)
    }
}

/// Exclusive end offset of a Windows file operation.
pub fn checked_end(offset: u64, length: u64) -> io::Result<u64> {
    offset
        .checked_add(length)
        .filter(|&end| end <= i64::MAX as u64)
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "positioned I/O exceeds the signed file offset",
            )
        })
}

/// This type owns the cursor. Windows FileExt changes it and a duplicated
/// handle shares it, so neither the cursor nor data-capable clones escape.
pub struct PositionedFile {
    file: File,
    cursor: Mutex<()>,
}

impl PositionedFile {
    pub(super) fn new(file: File) -> Self {
        Self {
            file,
            cursor: Mutex::new(()),
        }
    }

    pub(super) fn file(&self) -> &File {
        &self.file
    }

    pub fn read_exact_at(&self, offset: u64, bytes: &mut [u8]) -> Result<(), TransferError> {
        let _cursor = self.cursor.lock().map_err(|_| poisoned())?;
        transfer(
            offset,
            bytes.len(),
            io::ErrorKind::UnexpectedEof,
            |at, part| self.file.seek_read(&mut bytes[part], at),
        )
    }

    pub fn write_all_at(&self, offset: u64, bytes: &[u8]) -> Result<(), TransferError> {
        let _cursor = self.cursor.lock().map_err(|_| poisoned())?;
        transfer(offset, bytes.len(), io::ErrorKind::WriteZero, |at, part| {
            self.file.seek_write(&bytes[part], at)
        })
    }

    pub fn set_len(&self, bytes: u64) -> io::Result<()> {
        checked_end(0, bytes)?;
        let _cursor = self.cursor.lock().map_err(|_| poisoned().error)?;
        self.file.set_len(bytes)
    }

    /// Flush using the original writable handle.
    pub fn flush(&self) -> io::Result<()> {
        let _cursor = self.cursor.lock().map_err(|_| poisoned().error)?;
        self.file.sync_all()
    }
}

fn poisoned() -> TransferError {
    TransferError {
        transferred: 0,
        error: io::Error::other("positioned I/O cursor poisoned"),
    }
}

fn transfer(
    offset: u64,
    length: usize,
    stopped: io::ErrorKind,
    mut step: impl FnMut(u64, std::ops::Range<usize>) -> io::Result<usize>,
) -> Result<(), TransferError> {
    checked_end(offset, length as u64).map_err(|error| TransferError {
        transferred: 0,
        error,
    })?;
    let mut transferred = 0;
    while transferred < length {
        // The Windows I/O APIs take DWORD byte lengths, while slices use usize.
        let end = transferred + (length - transferred).min(u32::MAX as usize);
        match step(offset + transferred as u64, transferred..end) {
            Ok(0) => {
                return Err(TransferError {
                    transferred,
                    error: stopped.into(),
                });
            }
            Ok(count) if count <= end - transferred => transferred += count,
            Ok(_) => {
                return Err(TransferError {
                    transferred,
                    error: io::Error::other("I/O reported excess bytes"),
                });
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(TransferError { transferred, error }),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn win_signed_offsets_and_native_transfer_sizes() {
        let max = i64::MAX as u64;
        for (start, bytes, valid) in [
            (max - 1, 0, true),
            (max, 0, true),
            (max + 1, 0, false),
            (max - 1, 1, true),
            (max, 1, false),
            (max, 2, false),
            (u64::MAX, 1, false),
        ] {
            let observed = checked_end(start, bytes).is_ok();
            println!("offset {start} bytes + {bytes} bytes: expected {valid}, observed {observed}");
            assert_eq!(observed, valid);
        }
        let max_chunk = u32::MAX as usize;
        for (length, expected) in [(max_chunk - 1, 1), (max_chunk, 1), (max_chunk + 1, 2)] {
            let mut observed = 0;
            transfer(0, length, io::ErrorKind::WriteZero, |offset, range| {
                observed += 1;
                assert_eq!(offset, range.start as u64);
                assert!(range.len() <= max_chunk);
                Ok(range.len())
            })
            .unwrap();
            println!("{length} bytes: expected {expected} OS requests, observed {observed}");
            assert_eq!(observed, expected);
        }
    }

    #[test]
    fn win_short_io_accounts_for_progress_and_retries_interrupt() {
        for (kind, fail) in [
            (io::ErrorKind::UnexpectedEof, false),
            (io::ErrorKind::WriteZero, false),
            (io::ErrorKind::StorageFull, true),
        ] {
            let mut calls = 0;
            let error = transfer(9, 3, kind, |offset, range| {
                calls += 1;
                match calls {
                    1 => {
                        assert_eq!((offset, range), (9, 0..3));
                        Ok(1)
                    }
                    2 => {
                        assert_eq!((offset, range), (10, 1..3));
                        Err(io::ErrorKind::Interrupted.into())
                    }
                    3 if fail => Err(kind.into()),
                    3 => {
                        assert_eq!((offset, range), (10, 1..3));
                        Ok(0)
                    }
                    _ => unreachable!(),
                }
            })
            .unwrap_err();
            println!("after 1 byte: expected {kind:?}, observed {error}");
            assert_eq!(error.transferred, 1);
            assert_eq!(error.error.kind(), kind);
        }
    }
}
