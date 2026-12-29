use std::{
    io,
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
};

#[cfg(windows)]
use nacre_host::windows::files::{Directory, Name};
#[cfg(unix)]
use std::{fs, os::unix::fs::DirBuilderExt};

pub(super) struct Scratch(pub(super) PathBuf, #[cfg(windows)] Option<Directory>);

impl Scratch {
    pub(super) fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let root = std::env::temp_dir();
        #[cfg(windows)]
        let parent = Directory::open(&root).expect("pin fixture temp directory");
        loop {
            let name = format!(
                "nacre-pilot-test-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            );
            let path = root.join(&name);
            #[cfg(unix)]
            let result = fs::DirBuilder::new()
                .mode(0o700)
                .create(&path)
                .map(|()| Self(path));
            #[cfg(windows)]
            let result = parent
                .create_private_child(&Name::text(&name).unwrap())
                .map(|directory| Self(path, Some(directory)));
            match result {
                Ok(scratch) => return scratch,
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(error) => panic!("create private fixture directory: {error}"),
            }
        }
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        #[cfg(unix)]
        let removed = fs::remove_dir_all(&self.0);
        #[cfg(windows)]
        let removed = self.remove_windows();
        if let Err(error) = removed {
            if std::thread::panicking() {
                eprintln!("remove fixture {}: {error}", self.0.display());
            } else {
                panic!("remove fixture {}: {error}", self.0.display());
            }
        }
    }
}

#[cfg(windows)]
impl Scratch {
    fn remove_windows(&mut self) -> io::Result<()> {
        use nacre_host::publish::{Entry, remove_entry};

        let parent = Directory::open(self.0.parent().unwrap())?;
        let name = Name::native(self.0.file_name().unwrap())?;
        let directory = self.1.take().expect("live fixture directory");
        let identity = directory.identity();
        clear(&directory)?;
        drop(directory);
        remove_entry(Entry::open(&parent, &name.to_os_string(), identity)?)
    }
}

#[cfg(windows)]
fn clear(directory: &Directory) -> io::Result<()> {
    use nacre_host::publish::{Entry, remove_entry};

    directory.entries(|entry| {
        let name = Name::native(&entry.name)?;
        if directory.verify_name(&name, entry.identity)?.directory {
            let child = directory.open_child(&name)?;
            if child.identity() != entry.identity {
                return Err(io::Error::other("fixture directory changed"));
            }
            clear(&child)?;
        }
        remove_entry(Entry::open(directory, &entry.name, entry.identity)?)
    })
}
