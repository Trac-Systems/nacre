use crate::local::Verification as Verify;
use std::{
    cell::Cell,
    fs::File,
    io::{self, Read, Seek, SeekFrom},
    rc::Rc,
    time::Instant,
};

use nacre_codec::{Hash, Hasher};
use sha2::{Digest, Sha256};
use tokio::sync::watch;

use crate::local::{private, roots::Root};

use super::{Code, Kind, live};

pub(in super::super) const BLOCK: usize = 8192;

pub(in super::super) fn check_live(
    deadline: Instant,
    stop: Option<&watch::Receiver<bool>>,
) -> Result<(), Code> {
    if stop.is_some_and(|stop| *stop.borrow()) {
        return Err(Code::Cancelled);
    }
    live(deadline)
}

#[derive(Debug)]
struct ReadRefusal(Code);

impl std::fmt::Display for ReadRefusal {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.write_str(self.0.as_str())
    }
}

impl std::error::Error for ReadRefusal {}

pub(in super::super) fn io_code(error: io::Error) -> Code {
    io_code_ref(&error)
}

pub(super) fn io_code_ref(error: &io::Error) -> Code {
    error
        .get_ref()
        .and_then(|error| error.downcast_ref::<ReadRefusal>())
        .map_or(Code::Unavailable, |refusal| refusal.0)
}

pub(super) fn as_io(code: Code) -> io::Error {
    io::Error::other(ReadRefusal(code))
}

#[cfg(unix)]
type Stamp = (u64, u64, u64, i64, i64, i64, i64, u64);

#[cfg(unix)]
fn stamp(file: &File) -> io::Result<Stamp> {
    use std::os::unix::fs::MetadataExt as _;
    let info = file.metadata()?;
    Ok((
        info.dev(),
        info.ino(),
        info.len(),
        info.mtime(),
        info.mtime_nsec(),
        info.ctime(),
        info.ctime_nsec(),
        info.nlink(),
    ))
}

#[cfg(windows)]
type Stamp = nacre_host::windows::files::Stamp;

#[cfg(windows)]
fn stamp(file: &File) -> io::Result<Stamp> {
    use std::os::windows::io::AsHandle as _;
    nacre_host::windows::files::stamp(file.as_handle())
}

pub(in super::super) struct Checked<'a> {
    root: &'a Root,
    file: File,
    original: Stamp,
    digest: Hash,
    bytes: u64,
    consumed: u64,
    remaining: Rc<Cell<u64>>,
    deadline: Instant,
    stop: Option<watch::Receiver<bool>>,
    blake: blake3::Hasher,
    recipe: Option<Hasher>,
    sha256: Sha256,
}

impl<'a> Checked<'a> {
    pub(in super::super) fn open(
        root: &'a Root,
        kind: Kind,
        digest: Hash,
        bytes: u64,
        remaining: Rc<Cell<u64>>,
        deadline: Instant,
        stop: Option<watch::Receiver<bool>>,
    ) -> Result<Self, Code> {
        check_live(deadline, stop.as_ref())?;
        if bytes > remaining.get() {
            return Err(Code::LimitExceeded);
        }
        let file = private::open(root, &super::hex(digest)).map_err(super::super::storage)?;
        if file.metadata().map_err(io_code)?.len() != bytes {
            return Err(Code::StaleReference);
        }
        let original = stamp(&file).map_err(io_code)?;
        Ok(Self {
            root,
            file,
            original,
            digest,
            bytes,
            remaining,
            deadline,
            stop,
            consumed: 0,
            blake: blake3::Hasher::new(),
            recipe: (kind == Kind::Tokens).then(|| nacre_work::model::data_hasher(bytes)),
            sha256: Sha256::new(),
        })
    }

    fn unchanged(&self) -> Result<(), Code> {
        check_live(self.deadline, self.stop.as_ref())?;
        if stamp(&self.file).map_err(io_code)? != self.original {
            return Err(Code::StaleReference);
        }
        // Open the digest name only to compare the namespace binding.
        let current = private::open(self.root, &super::hex(self.digest)).map_err(|error| {
            match error.kind() {
                io::ErrorKind::NotFound | io::ErrorKind::PermissionDenied => Code::StaleReference,
                _ => Code::Unavailable,
            }
        })?;
        if stamp(&current).map_err(io_code)? != self.original {
            return Err(Code::StaleReference);
        }
        Ok(())
    }

    fn verify(&mut self) -> Result<(), Code> {
        check_live(self.deadline, self.stop.as_ref())?;
        if self.consumed != self.bytes
            || read_retry(&mut self.file, &mut [0]).map_err(io_code)? != 0
        {
            return Err(Verify::ObjectLength.refuse());
        }
        self.unchanged()?;
        let actual = self
            .recipe
            .as_ref()
            .map_or_else(|| *self.blake.finalize().as_bytes(), Hasher::finalize);
        if actual != self.digest {
            return Err(Verify::ObjectDigest.refuse());
        }
        Ok(())
    }

    pub(in super::super) fn finish(mut self) -> Result<Hash, Code> {
        self.verify()?;
        Ok(self.sha256.finalize().into())
    }

    pub(super) fn seekable(mut self, sha256: Hash) -> Result<SeekChecked<'a>, Code> {
        let mut block = [0; BLOCK];
        while self.read(&mut block).map_err(io_code)? != 0 {}
        self.verify()?;
        if <Hash>::from(self.sha256.finalize_reset()) != sha256 {
            return Err(Verify::SeekDigest.refuse());
        }
        let position = self.bytes;
        Ok(SeekChecked {
            checked: self,
            position,
        })
    }

    fn read_at_position(&mut self, position: u64, buffer: &mut [u8]) -> io::Result<usize> {
        check_live(self.deadline, self.stop.as_ref()).map_err(as_io)?;
        if buffer.is_empty() || position == self.bytes {
            return Ok(0);
        }
        let size = (buffer.len().min(BLOCK) as u64)
            .min(self.bytes - position)
            .min(self.remaining.get());
        if size == 0 {
            return Err(as_io(Code::LimitExceeded));
        }
        let n = read_retry(&mut self.file, &mut buffer[..size as usize])?;
        if n == 0 {
            return Err(as_io(Code::StaleReference));
        }
        self.remaining.set(self.remaining.get() - n as u64);
        Ok(n)
    }
}

fn read_retry(file: &mut File, buffer: &mut [u8]) -> io::Result<usize> {
    loop {
        match file.read(buffer) {
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            result => return result,
        }
    }
}

impl Read for Checked<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let n = self.read_at_position(self.consumed, buffer)?;
        self.consumed += n as u64;
        match &mut self.recipe {
            Some(hash) => hash.update(&buffer[..n]),
            None => {
                self.blake.update(&buffer[..n]);
            }
        }
        self.sha256.update(&buffer[..n]);
        Ok(n)
    }
}

pub(super) struct SeekChecked<'a> {
    checked: Checked<'a>,
    position: u64,
}

impl SeekChecked<'_> {
    pub(super) fn finish(self) -> Result<(), Code> {
        self.checked.unchanged()
    }
}

impl Read for SeekChecked<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let n = self.checked.read_at_position(self.position, buffer)?;
        self.position += n as u64;
        Ok(n)
    }
}

impl Seek for SeekChecked<'_> {
    fn seek(&mut self, target: SeekFrom) -> io::Result<u64> {
        check_live(self.checked.deadline, self.checked.stop.as_ref()).map_err(as_io)?;
        let target = match target {
            SeekFrom::Start(offset) => i128::from(offset),
            SeekFrom::Current(offset) => i128::from(self.position) + i128::from(offset),
            SeekFrom::End(offset) => i128::from(self.checked.bytes) + i128::from(offset),
        };
        let target = u64::try_from(target)
            .ok()
            .filter(|&offset| offset <= self.checked.bytes)
            .ok_or_else(|| as_io(Verify::SeekRange.refuse()))?;
        if target != self.position {
            self.checked.file.seek(SeekFrom::Start(target))?;
            self.position = target;
        }
        Ok(target)
    }
}

#[cfg(test)]
mod tests {
    use std::{io::BufReader, time::Duration};

    use crate::local::roots::tests::TestTree;

    use super::*;

    fn setup(root: &Root, bytes: &[u8]) -> Hash {
        let digest = *blake3::hash(bytes).as_bytes();
        private::replace(root, &super::super::hex(digest), bytes).unwrap();
        digest
    }

    #[test]
    fn fetched_checked_reader_accounts_for_read_ahead_and_exact_eof() {
        let tree = TestTree::new();
        let data = Root::approve_data(tree.0.to_str().unwrap()).unwrap();
        let work = data.create_dir("staged").unwrap();
        let raw = b"abc";
        let digest = setup(&work, raw);
        let deadline = Instant::now() + Duration::from_secs(30);
        let read = Rc::new(Cell::new(raw.len() as u64));
        let opened = Checked::open(
            &work,
            Kind::FetchedFile,
            digest,
            3,
            read.clone(),
            deadline,
            None,
        )
        .unwrap();
        let mut buffer = BufReader::with_capacity(2, opened);
        let mut byte = [0];
        buffer.read_exact(&mut byte).unwrap();
        assert_eq!(byte, *b"a");
        assert_eq!(read.get(), 1);
        buffer.read_exact(&mut byte).unwrap();
        assert_eq!(byte, *b"b");
        assert_eq!(read.get(), 1);
        buffer.read_exact(&mut byte).unwrap();
        assert_eq!(byte, *b"c");
        assert_eq!(read.get(), 0);
        assert_eq!(buffer.read(&mut byte).unwrap(), 0);
        assert_eq!(buffer.into_inner().finish(), Ok(Sha256::digest(raw).into()));
        let no_budget = Checked::open(&work, Kind::FetchedFile, digest, 3, read, deadline, None);
        assert!(matches!(no_budget, Err(Code::LimitExceeded)));
    }

    #[test]
    fn fetched_checked_reader_detects_replacement_and_cancellation() {
        let tree = TestTree::new();
        let data = Root::approve_data(tree.0.to_str().unwrap()).unwrap();
        let work = data.create_dir("staged").unwrap();
        let raw = b"xyz";
        let digest = setup(&work, raw);
        let name = super::super::hex(digest);
        let deadline = Instant::now() + Duration::from_secs(30);
        let read = Rc::new(Cell::new(6));
        let mut opened = Checked::open(
            &work,
            Kind::FetchedFile,
            digest,
            3,
            read.clone(),
            deadline,
            None,
        )
        .unwrap();
        let mut bytes = [0; 3];
        opened.read_exact(&mut bytes).unwrap();
        private::replace(&work, &name, raw).unwrap();
        assert_eq!(opened.finish(), Err(Code::StaleReference));

        let (control, stop) = watch::channel(false);
        let mut opened = Checked::open(
            &work,
            Kind::FetchedFile,
            digest,
            3,
            read,
            deadline,
            Some(stop),
        )
        .unwrap();
        control.send_replace(true);
        assert_eq!(
            io_code(opened.read(&mut bytes).unwrap_err()),
            Code::Cancelled
        );
    }

    #[test]
    fn fetched_checked_reader_refuses_incomplete_reads_and_lost_allowance() {
        let tree = TestTree::new();
        let data = Root::approve_data(tree.0.to_str().unwrap()).unwrap();
        let work = data.create_dir("staged").unwrap();
        let digest = setup(&work, b"abc");
        let deadline = Instant::now() + Duration::from_secs(30);
        let read = Rc::new(Cell::new(3));
        let mut opened = Checked::open(
            &work,
            Kind::FetchedFile,
            digest,
            3,
            read.clone(),
            deadline,
            None,
        )
        .unwrap();
        let mut byte = [0];
        opened.read_exact(&mut byte).unwrap();
        read.set(0);
        assert_eq!(
            io_code(opened.read(&mut byte).unwrap_err()),
            Code::LimitExceeded
        );
        assert_eq!(opened.finish(), Err(Code::Unverified));
    }

    #[test]
    fn fetched_checked_reader_meters_seeks_and_rechecks_identity() {
        let tree = TestTree::new();
        let data = Root::approve_data(tree.0.to_str().unwrap()).unwrap();
        let work = data.create_dir("staged").unwrap();
        let raw = b"abc";
        let digest = setup(&work, raw);
        let sha256 = Sha256::digest(raw).into();
        let deadline = Instant::now() + Duration::from_secs(30);
        let remaining = Rc::new(Cell::new(6));
        let (control, stop) = watch::channel(false);
        let open = || {
            Checked::open(
                &work,
                Kind::FetchedFile,
                digest,
                3,
                remaining.clone(),
                deadline,
                Some(stop.clone()),
            )
            .unwrap()
        };
        assert!(matches!(open().seekable([0; 32]), Err(Code::Unverified)));
        assert_eq!(remaining.get(), 3);
        remaining.set(7);
        let mut reader = open().seekable(sha256).unwrap();
        assert_eq!(remaining.get(), 4);
        assert_eq!(reader.seek(SeekFrom::End(0)).unwrap(), 3);
        assert_eq!(reader.read(&mut [0]).unwrap(), 0);
        assert_eq!(
            io_code(reader.seek(SeekFrom::Current(1)).unwrap_err()),
            Code::Unverified
        );
        assert_eq!(
            io_code(reader.seek(SeekFrom::Start(u64::MAX)).unwrap_err()),
            Code::Unverified
        );
        reader.seek(SeekFrom::End(-2)).unwrap();
        let mut tail = [0; 2];
        reader.read_exact(&mut tail).unwrap();
        assert_eq!(tail, *b"bc");
        reader.seek(SeekFrom::Start(0)).unwrap();
        reader.read_exact(&mut tail).unwrap();
        assert_eq!(tail, *b"ab");
        assert_eq!(remaining.get(), 0);
        assert_eq!(
            io_code(reader.read(&mut [0]).unwrap_err()),
            Code::LimitExceeded
        );
        private::replace(&work, &super::super::hex(digest), raw).unwrap();
        assert_eq!(reader.finish(), Err(Code::StaleReference));

        remaining.set(3);
        let mut reader = open().seekable(sha256).unwrap();
        control.send_replace(true);
        assert_eq!(
            io_code(reader.seek(SeekFrom::Start(0)).unwrap_err()),
            Code::Cancelled
        );
        assert_eq!(reader.finish(), Err(Code::Cancelled));
    }
}
