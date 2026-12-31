use std::{
    io,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

#[cfg(windows)]
use nacre_host::windows::files::{Directory, Name};
#[cfg(windows)]
use std::{env, fs};
#[cfg(unix)]
use std::{fs, os::unix::fs::DirBuilderExt};

pub(crate) struct TempTree(pub(crate) PathBuf, #[cfg(windows)] Option<Directory>);

impl TempTree {
    pub(crate) fn new() -> Self {
        Self::create().expect("create private fixture directory")
    }

    pub(crate) fn create() -> io::Result<Self> {
        // Keep Unix socket paths short. Windows needs a checked local NTFS root.
        #[cfg(unix)]
        let parent = Path::new("/tmp").canonicalize()?;
        #[cfg(windows)]
        let parent = match env::var_os("NACRE_TEST_TEMP_ROOT") {
            Some(path) => PathBuf::from(path),
            None => env::temp_dir(),
        };
        let name = fixture_name()?;
        let path = parent.join(&name);
        #[cfg(unix)]
        {
            fs::DirBuilder::new().mode(0o700).create(&path)?;
            Ok(Self(path))
        }
        #[cfg(windows)]
        {
            let directory = Directory::open(&parent)?.create_private_child(&Name::text(&name)?)?;
            Ok(Self(path, Some(directory)))
        }
    }

    #[cfg(windows)]
    pub(crate) fn build_tree() -> io::Result<Self> {
        // Use the Cargo artifact directory's execute permissions for test
        // binaries and build scripts. Keep the fixture data in a private tree.
        let executable = env::current_exe()?;
        let parent = executable.parent().ok_or(io::ErrorKind::InvalidInput)?;
        let directory = Directory::open(parent)?;
        let name = fixture_name()?;
        directory.with_native_path(|path| fs::create_dir(path.join(&name)))?;
        let child = directory.open_child(&Name::text(&name)?)?;
        Ok(Self(parent.join(name), Some(child)))
    }

    #[allow(
        dead_code,
        reason = "The daemon unit tests also include the fixture tree alone."
    )]
    pub(crate) fn command(&self, executable: impl AsRef<Path>) -> Command {
        let mut command = Command::new(executable.as_ref());
        command
            .env_clear()
            .env("NACRE_NT1_TEST_ACCOUNT_HOME", self.0.join("account"))
            // The exam flows these fixtures drive predate the node-local
            // exam posting pause; its own tests cover the paused default.
            .env("NACRE_EXAM_POSTING", "resume")
            .current_dir(&self.0)
            .stdin(Stdio::null());
        #[cfg(unix)]
        command.env("TMPDIR", &self.0);
        #[cfg(windows)]
        {
            command.env("TEMP", &self.0).env("TMP", &self.0);
            if let Some(root) = env::var_os("SystemRoot") {
                command.env("SystemRoot", root);
            }
        }
        command
    }
}

fn fixture_name() -> io::Result<String> {
    let mut random = [0; 8];
    getrandom::fill(&mut random).map_err(io::Error::other)?;
    Ok(format!("nacre-nt1-{:016x}", u64::from_ne_bytes(random)))
}

impl Drop for TempTree {
    fn drop(&mut self) {
        #[cfg(unix)]
        let _ = fs::remove_dir_all(&self.0);
        #[cfg(windows)]
        if let Err(error) = self.remove_windows() {
            if std::thread::panicking() {
                eprintln!("remove fixture {}: {error}", self.0.display());
            } else {
                panic!("remove fixture {}: {error}", self.0.display());
            }
        }
    }
}

#[cfg(windows)]
impl TempTree {
    fn remove_windows(&mut self) -> io::Result<()> {
        use nacre_host::publish::{Entry, remove_entry};

        let parent = Directory::open(self.0.parent().unwrap())?;
        let name = self.0.file_name().unwrap();
        let directory = self.1.take().expect("live fixture directory");
        let identity = directory.identity();
        clear(&directory)?;
        drop(directory);
        remove_entry(Entry::open(&parent, name, identity)?)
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
