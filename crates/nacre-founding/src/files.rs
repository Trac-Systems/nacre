//! Portable private file handling. Inputs are regular files, never links.
//! Outputs are new private files in a fresh directory, published by one
//! rename once complete.

use std::{
    fs,
    io::{self, Read, Write},
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

use crate::{Error, Result};

/// Read one regular file of at most `max` bytes.
pub(crate) fn read(path: &Path, max: u64) -> Result<Vec<u8>> {
    let metadata = fs::symlink_metadata(path).map_err(|error| Error::io(path, error))?;
    if !metadata.file_type().is_file() {
        return Err(Error::refused(format!(
            "{} is not a regular file",
            path.display()
        )));
    }
    if metadata.len() > max {
        return Err(Error::refused(format!(
            "{} has {} bytes, more than {max}",
            path.display(),
            metadata.len()
        )));
    }
    let file = fs::File::open(path).map_err(|error| Error::io(path, error))?;
    let mut raw = Vec::new();
    raw.try_reserve_exact(metadata.len() as usize)
        .map_err(|_| Error::refused(format!("{} does not fit in memory", path.display())))?;
    file.take(max.saturating_add(1))
        .read_to_end(&mut raw)
        .map_err(|error| Error::io(path, error))?;
    if raw.len() as u64 != metadata.len() {
        return Err(Error::refused(format!(
            "{} changed while it was read",
            path.display()
        )));
    }
    Ok(raw)
}

/// Require that nothing, not even a dangling link, occupies `path`.
pub(crate) fn absent(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(_) => Err(Error::refused(format!("{} already exists", path.display()))),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(Error::io(path, error)),
    }
}

/// Require an existing directory that is not a link.
pub(crate) fn directory(path: &Path) -> Result<()> {
    let metadata = fs::symlink_metadata(path).map_err(|error| Error::io(path, error))?;
    if !metadata.file_type().is_dir() {
        return Err(Error::refused(format!(
            "{} is not a directory",
            path.display()
        )));
    }
    Ok(())
}

pub(crate) fn create_dir(path: &Path) -> Result<()> {
    #[cfg(unix)]
    let builder = {
        let mut builder = fs::DirBuilder::new();
        std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
        builder
    };
    #[cfg(not(unix))]
    let builder = fs::DirBuilder::new();
    builder.create(path).map_err(|error| Error::io(path, error))
}

/// Write a new private file and sync its contents.
pub(crate) fn write_new(path: &Path, raw: &[u8]) -> Result<()> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options.open(path).map_err(|error| Error::io(path, error))?;
    file.write_all(raw)
        .and_then(|()| file.sync_all())
        .map_err(|error| Error::io(path, error))
}

/// Every regular file below `root` by its `/`-separated relative name, in
/// byte order. Links and other special entries refuse.
pub(crate) fn tree(root: &Path) -> Result<Vec<String>> {
    directory(root)?;
    let mut names = Vec::new();
    let mut pending = vec![(root.to_path_buf(), String::new())];
    while let Some((dir, prefix)) = pending.pop() {
        for entry in fs::read_dir(&dir).map_err(|error| Error::io(&dir, error))? {
            let entry = entry.map_err(|error| Error::io(&dir, error))?;
            let path = entry.path();
            let name = entry.file_name().into_string().map_err(|_| {
                Error::refused(format!("{} has a name that is not UTF-8", path.display()))
            })?;
            let relative = format!("{prefix}{name}");
            let kind = entry.file_type().map_err(|error| Error::io(&path, error))?;
            if kind.is_dir() {
                pending.push((path, format!("{relative}/")));
            } else if kind.is_file() {
                names.push(relative);
            } else {
                return Err(Error::refused(format!(
                    "{} is neither a regular file nor a directory",
                    path.display()
                )));
            }
        }
    }
    names.sort();
    Ok(names)
}

/// Join a canonical `/`-separated relative name below `root`.
pub(crate) fn join(root: &Path, name: &str) -> PathBuf {
    name.split('/')
        .fold(root.to_path_buf(), |path, part| path.join(part))
}

/// A private output directory written beside its final name and moved
/// there only when complete. Dropping it unpublished removes it.
pub(crate) struct Publication {
    temp: PathBuf,
    target: PathBuf,
    published: bool,
}

impl Publication {
    pub(crate) fn new(target: &Path) -> Result<Self> {
        absent(target)?;
        let name = target
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or_else(|| Error::usage(format!("{} has no UTF-8 name", target.display())))?;
        let parent = match target.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => parent,
            _ => Path::new("."),
        };
        directory(parent)?;
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_nanos());
        let temp = parent.join(format!(".{name}.partial-{}-{nanos}", std::process::id()));
        create_dir(&temp)?;
        Ok(Self {
            temp,
            target: target.to_path_buf(),
            published: false,
        })
    }

    pub(crate) fn path(&self) -> &Path {
        &self.temp
    }

    pub(crate) fn publish(mut self) -> Result<()> {
        absent(&self.target)?;
        fs::rename(&self.temp, &self.target).map_err(|error| Error::io(&self.target, error))?;
        self.published = true;
        #[cfg(unix)]
        if let Some(parent) = self.target.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::File::open(parent)
                .and_then(|dir| dir.sync_all())
                .map_err(|error| Error::io(parent, error))?;
        }
        Ok(())
    }
}

impl Drop for Publication {
    fn drop(&mut self) {
        if !self.published {
            let _ = fs::remove_dir_all(&self.temp);
        }
    }
}
