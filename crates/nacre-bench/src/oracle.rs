use std::{
    fs::File,
    io::{self, BufReader, Cursor, Read},
    path::Path,
};

use nacre_codec::{Encode, HashContext, Hasher};
use nacre_scorer::{QuantizedWeights, ScoredLoss, ScorerBundle, Sequence};
use nacre_store::Manifest;

use crate::Result;

pub type Output = [u128; 8];

pub fn output(scored: ScoredLoss) -> Output {
    let s = scored.saturations;
    [
        u128::from(scored.loss),
        s.embedding.count(),
        s.mixing.count(),
        s.kda.count(),
        s.sparse.count(),
        s.feed_forward.count(),
        s.head.count(),
        s.mtp.count(),
    ]
}

pub struct Key {
    bytes: Vec<u8>,
    count: usize,
}

impl Key {
    pub fn new(
        manifest: &Manifest,
        packed: &QuantizedWeights,
        inputs: &[Sequence],
    ) -> Result<Self> {
        if manifest.model_hash() != packed.model_hash() {
            return Err("oracle model differs from packed model".into());
        }
        let count = inputs.len();
        let mut bytes = b"NACRE-CPU-ORACLE\x02".to_vec();
        packed.model_hash().encode(&mut bytes);
        for selector in packed.definitions().selectors() {
            selector.encode(&mut bytes);
        }
        manifest.format().encode(&mut bytes);
        ScorerBundle::for_manifest(manifest)?
            .hash()
            .encode(&mut bytes);
        (count as u64).encode(&mut bytes);

        let mut ordered = Hasher::new(HashContext::ScoreVector);
        ordered.update(b"nacre-bench oracle inputs v1");
        for input in inputs {
            ordered.update(&(input.ids.len() as u64).to_le_bytes());
            ordered.update(&input.first.to_le_bytes());
            for id in &input.ids {
                ordered.update(&id.to_le_bytes());
            }
        }
        ordered.finalize().encode(&mut bytes);
        Ok(Self { bytes, count })
    }

    pub fn read(&self, path: &Path) -> Result<Vec<Output>> {
        let mut reader = BufReader::new(open_reference(path)?);
        let mut header = vec![0; self.bytes.len()];
        reader.read_exact(&mut header)?;
        if header != self.bytes {
            return Err("oracle key differs from the model, definitions or ordered inputs".into());
        }
        let mut entries = Vec::new();
        entries.try_reserve_exact(self.count)?;
        for _ in 0..self.count {
            let mut entry = Output::default();
            for field in &mut entry {
                let mut bytes = [0; size_of::<u128>()];
                reader.read_exact(&mut bytes)?;
                *field = u128::from_le_bytes(bytes);
            }
            entries.push(entry);
        }
        if reader.read(&mut [0])? != 0 {
            return Err("oracle has trailing bytes".into());
        }
        Ok(entries)
    }

    pub fn write(&self, path: &Path, entries: &[Output]) -> Result<()> {
        if entries.len() != self.count {
            return Err("cannot write an incomplete oracle".into());
        }
        let length = entries
            .len()
            .checked_mul(size_of::<Output>())
            .and_then(|length| length.checked_add(self.bytes.len()))
            .ok_or("oracle byte length overflow")?;
        let mut row = Cursor::new([0; size_of::<Output>()]);
        row.set_position(size_of::<Output>() as u64);
        let payload = OracleEntries {
            entries: entries.iter(),
            row,
        };
        write_reference(
            path,
            self.bytes.as_slice().chain(payload),
            u64::try_from(length)?,
            true,
        )
    }
}

struct OracleEntries<'a> {
    entries: std::slice::Iter<'a, Output>,
    row: Cursor<[u8; size_of::<Output>()]>,
}

impl Read for OracleEntries<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.row.position() == size_of::<Output>() as u64
            && let Some(entry) = self.entries.next()
        {
            for (field, bytes) in entry.iter().zip(
                self.row
                    .get_mut()
                    .as_chunks_mut::<{ size_of::<u128>() }>()
                    .0,
            ) {
                bytes.copy_from_slice(&field.to_le_bytes());
            }
            self.row.set_position(0);
        }
        self.row.read(buf)
    }
}

fn parent(path: &Path) -> &Path {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}

#[cfg(not(windows))]
pub fn open_reference(path: &Path) -> Result<impl Read + use<>> {
    Ok(File::open(path)?)
}

#[cfg(not(windows))]
pub fn write_reference(
    path: &Path,
    mut input: impl Read,
    length: u64,
    replace: bool,
) -> Result<()> {
    #[cfg(unix)]
    use std::os::unix::fs::OpenOptionsExt;
    use std::{
        fs::{self, OpenOptions},
        io::Write,
    };

    let parent = parent(path);
    let mut open = OpenOptions::new();
    open.write(true).create_new(true);
    #[cfg(unix)]
    open.mode(0o600);
    let mut attempt = 0u64;
    let (temporary, file) = loop {
        let temporary = parent.join(format!(".nacre-bench-{}-{attempt}.tmp", std::process::id()));
        match open.open(&temporary) {
            Ok(file) => break (temporary, file),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                attempt = attempt.checked_add(1).ok_or(error)?;
            }
            Err(error) => return Err(error.into()),
        }
    };
    struct Stage(Option<std::path::PathBuf>);
    impl Drop for Stage {
        fn drop(&mut self) {
            if let Some(path) = self.0.take() {
                let _ = fs::remove_file(path);
            }
        }
    }
    let mut temporary = Stage(Some(temporary));
    let mut file = io::BufWriter::new(file);
    if io::copy(&mut input.by_ref().take(length), &mut file)? != length {
        return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into());
    }
    if input.read(&mut [0])? != 0 {
        return Err(io::Error::from(io::ErrorKind::InvalidData).into());
    }
    file.flush()?;
    file.get_ref().sync_all()?;
    let staged = temporary.0.as_ref().expect("live stage");
    if replace {
        fs::rename(staged, path)?;
        // Rename consumed the stage name. Its cleanup must not remove another file.
        temporary.0 = None;
    } else {
        fs::hard_link(staged, path)?;
        drop(temporary);
    }
    #[cfg(unix)]
    File::open(parent)?.sync_all()?;
    Ok(())
}

#[cfg(windows)]
pub use windows::{open_reference, write_reference};

#[cfg(windows)]
mod windows {
    use std::{io::ErrorKind, os::windows::ffi::OsStrExt};

    use nacre_host::windows::{
        commit::{Barrier, Journal},
        files::{Directory, Name, PinnedFile, ReaderShare},
    };

    use super::*;

    fn names(path: &Path) -> io::Result<(Name, Name)> {
        let file = path.file_name().ok_or(ErrorKind::InvalidInput)?;
        let mut hash = Hasher::new(HashContext::ScoreVector);
        hash.update(b"nacre-bench reference recovery v1");
        for unit in file.encode_wide() {
            hash.update(&unit.to_le_bytes());
        }
        let workspace = format!(".bench-redo-{}", crate::hex(&hash.finalize()));
        Ok((Name::native(file)?, Name::text(&workspace)?))
    }

    pub fn open_reference(path: &Path) -> Result<Box<dyn Read>> {
        let absolute = std::path::absolute(path)?;
        let directory = Directory::open(parent(&absolute))?;
        let (target, workspace) = names(&absolute)?;
        if directory.probe(&workspace)?.is_some() {
            let private = Directory::open_private(parent(&absolute))?;
            let journal = Journal::open(&private, &workspace, &target, &mut |_| Ok(()))?;
            if journal.generation().is_some() {
                let file = journal.read(ReaderShare::Replaceable)?;
                let length = file.stamp()?.length;
                return Ok(Box::new(ReferenceReader {
                    file,
                    length,
                    offset: 0,
                }));
            }
        }
        // Committed fixtures written before journaling, including Unix copies.
        Ok(Box::new(File::open(&absolute)?))
    }

    struct ReferenceReader {
        file: PinnedFile,
        length: u64,
        offset: u64,
    }

    impl Read for ReferenceReader {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let count = self
                .length
                .saturating_sub(self.offset)
                .min(buf.len() as u64) as usize;
            if count != 0 {
                self.file
                    .io()
                    .read_exact_at(self.offset, &mut buf[..count])
                    .map_err(io::Error::from)?;
                self.offset += count as u64;
            }
            Ok(count)
        }
    }

    pub fn write_reference(
        path: &Path,
        input: impl Read,
        length: u64,
        replace: bool,
    ) -> Result<()> {
        publish(path, input, length, replace, &mut |_| Ok(()))
    }

    pub(super) fn publish(
        path: &Path,
        input: impl Read,
        length: u64,
        replace: bool,
        hook: &mut impl FnMut(Barrier) -> io::Result<()>,
    ) -> Result<()> {
        let absolute = std::path::absolute(path)?;
        let directory = Directory::open_private(parent(&absolute))?;
        let (target, workspace) = names(&absolute)?;
        if directory.probe(&workspace)?.is_none() && directory.probe(&target)?.is_some() {
            // A legacy reference has no redo generation to authorize replacement.
            return Err(io::Error::from(ErrorKind::AlreadyExists).into());
        }
        let mut journal = Journal::open_with_progress(&directory, &workspace, &target, hook)?;
        if !replace && journal.generation().is_some() {
            return Err(io::Error::from(ErrorKind::AlreadyExists).into());
        }
        journal.commit(
            input,
            length,
            false,
            |stage| {
                if stage.length()? != length {
                    return Err(ErrorKind::InvalidData.into());
                }
                Ok(())
            },
            hook,
        )?;
        Ok(())
    }
}

#[cfg(all(test, windows))]
mod tests {
    use std::{env, fs, process::Command};

    use nacre_host::windows::{
        commit::{Barrier, Operation},
        files::{Directory, Name},
    };

    use super::*;

    #[test]
    fn win_reference_process_interruption() -> Result<()> {
        const CHILD: &str = "NACRE_ORACLE_CRASH_PATH";
        let old = b"complete old reference";
        let new = b"complete next reference";
        if let Some(path) = env::var_os(CHILD) {
            let stop = match env::var("NACRE_ORACLE_CRASH_AT")?.as_str() {
                "stage" => Operation::WriteStage,
                "rename" => Operation::Rename,
                other => return Err(format!("unexpected publication barrier {other}").into()),
            };
            windows::publish(
                Path::new(&path),
                new.as_slice(),
                new.len() as u64,
                true,
                &mut |at| {
                    if at == Barrier::After(stop) {
                        std::process::exit(86);
                    }
                    Ok(())
                },
            )?;
            return Err("child missed publication barrier".into());
        }
        let root = env::temp_dir();
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos();
        let name = format!("nacre-oracle-ref-{}-{nonce}", std::process::id());
        let directory = Directory::open(&root)?.create_private_child(&Name::text(&name)?)?;
        let path = root.join(name);
        let marker = path.join("synthetic-v1-tiny.id");
        let oracle = path.join("cpu.oracle");
        let read = |file: &Path| -> Result<Vec<u8>> {
            let mut bytes = Vec::new();
            open_reference(file)?.read_to_end(&mut bytes)?;
            Ok(bytes)
        };
        let result = (|| -> Result<()> {
            // Stop a first generation after writing staged bytes, then retry it.
            let child = |file: &Path, barrier: &str| -> Result<()> {
                let output = Command::new(env::current_exe()?)
                    .args([
                        "--exact",
                        "oracle::tests::win_reference_process_interruption",
                    ])
                    .env(CHILD, file)
                    .env("NACRE_ORACLE_CRASH_AT", barrier)
                    .output()?;
                assert_eq!(
                    output.status.code(),
                    Some(86),
                    "{}",
                    String::from_utf8_lossy(&output.stderr)
                );
                Ok(())
            };
            child(&marker, "stage")?;
            assert!(!marker.exists());
            assert!(open_reference(&marker).is_err());
            write_reference(&marker, old.as_slice(), old.len() as u64, false)?;
            assert!(write_reference(&marker, new.as_slice(), new.len() as u64, false).is_err());
            assert_eq!(read(&marker)?, old);
            write_reference(&oracle, old.as_slice(), old.len() as u64, true)?;
            child(&oracle, "stage")?;
            assert_eq!(read(&oracle)?, old);
            child(&oracle, "rename")?;
            assert_eq!(read(&oracle)?, new);
            assert_eq!(read(&oracle)?, new);
            println!(
                "reference interruption: initial stage absent, replacement stage preserved {} bytes, rename recovered {} bytes",
                old.len(),
                new.len()
            );
            Ok(())
        })();
        drop(directory);
        fs::remove_dir_all(path)?;
        result
    }
}
