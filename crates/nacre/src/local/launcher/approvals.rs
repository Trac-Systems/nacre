use std::{collections::BTreeMap, io, path::Path};

#[cfg(unix)]
use std::{
    fs::OpenOptions,
    io::{BufRead, BufReader, IsTerminal, Read, Write},
    os::unix::fs::MetadataExt,
};

#[cfg(unix)]
use rustix::fs::{FlockOperation, flock};

#[cfg(windows)]
use {
    super::super::manifest::schema::Code,
    nacre_host::windows::{
        console::PrivateConsole,
        files::{Name, sharing_as_would_block},
        lease::{Lease, Mode},
        process::install_console_cancel,
    },
    std::{
        io::IsTerminal,
        time::{Duration, Instant},
    },
};

use super::{
    super::{
        codec::{self, Value},
        private,
    },
    Root, RootKind,
};
use crate::failure::Failure;

const FILE: &str = "approvals.json";
const MAX_BYTES: u64 = 128 * 1024;
const CONFIRMATION: &[u8] = b"yes\n";
const ANSWER_BYTES: usize = CONFIRMATION.len();
#[cfg(windows)]
const WRITER: &str = ".nacre-approvals-writer";
#[cfg(windows)]
const CONFIRMATION_WAIT: Duration = Duration::from_secs(10);
const SHAPE: &str = "{version:U,data?:Text,import?:Text,export?:Text,backup?:Text,data_identity?:Text,import_identity?:Text}";

/// The confirmed directory's pin: the Unix device and inode, or on Windows
/// the volume serial and the 128-bit file ID in lowercase hex.
pub(in crate::local) fn identity(root: &Root) -> io::Result<Value> {
    #[cfg(unix)]
    let pin = {
        let metadata = root.launcher_dir().metadata()?;
        format!("{}:{}", metadata.dev(), metadata.ino())
    };
    #[cfg(windows)]
    let pin = {
        let identity = root.identity()?;
        let id: String = identity
            .id
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        format!("{}:{id}", identity.volume_serial)
    };
    Ok(Value::String(pin))
}

fn pin_field(kind: RootKind) -> Option<&'static str> {
    match kind {
        RootKind::Data => Some("data_identity"),
        RootKind::Import => Some("import_identity"),
        _ => None,
    }
}

pub(super) fn check_install(
    config: &Root,
    data: &Root,
    selected: &Path,
    import: &Root,
) -> io::Result<()> {
    let denied = || io::Error::from(io::ErrorKind::PermissionDenied);
    let approvals = load(config)?;
    let data_path = approvals
        .get("data")
        .and_then(Value::as_str)
        .ok_or_else(denied)?;
    let import_path = approvals
        .get("import")
        .and_then(Value::as_str)
        .ok_or_else(denied)?;
    if Path::new(data_path).as_os_str() != selected.as_os_str()
        || approvals.get("data_identity") != Some(&identity(data)?)
        || approvals.get("import_identity") != Some(&identity(import)?)
    {
        return Err(denied());
    }
    data.check_writer_path(selected)?;
    let current_import = Root::approve(import_path, Some(data))?;
    if current_import.identity()? != import.identity()? {
        return Err(denied());
    }
    Ok(())
}

pub(super) fn load(config: &Root) -> io::Result<BTreeMap<String, Value>> {
    private::check_config_dir(config)?;
    let bytes = private::read_config(config, FILE, MAX_BYTES)?;
    match codec::decode_document(&bytes, SHAPE) {
        Ok(Value::Object(fields)) if fields.get("version") == Some(&Value::Integer(1)) => {
            Ok(fields)
        }
        _ => Err(io::ErrorKind::InvalidData.into()),
    }
}

pub(super) fn bind(
    config: &Root,
    approvals: &BTreeMap<String, Value>,
) -> io::Result<[Option<Root>; 4]> {
    let path = |kind: RootKind| approvals.get(kind.field()).and_then(Value::as_str);
    #[cfg(windows)]
    {
        Root::bind_approvals(
            config,
            [
                RootKind::Data,
                RootKind::Import,
                RootKind::Export,
                RootKind::Backup,
            ]
            .map(path),
        )
    }
    #[cfg(unix)]
    {
        let data = path(RootKind::Data).map(Root::approve_data).transpose()?;
        let open = |kind| {
            path(kind)
                .map(|p| Root::approve(p, data.as_ref()))
                .transpose()
        };
        let import = open(RootKind::Import)?;
        let export = open(RootKind::Export)?;
        let backup = open(RootKind::Backup)?;
        let roots = [data, import, export, backup];
        let approved: Vec<_> = roots.iter().flatten().collect();
        config.check_outside(&approved)?;
        Ok(roots)
    }
}

#[cfg(test)]
pub(super) fn save(config: &Root, kind: RootKind, path: &str) -> io::Result<()> {
    let confirmed = Root::approve(path, None)?;
    save_confirmed(config, kind, path, &confirmed)
}

fn save_confirmed(config: &Root, kind: RootKind, path: &str, confirmed: &Root) -> io::Result<()> {
    #[cfg(unix)]
    {
        // Readers see one complete file through the atomic rename.
        flock(config.launcher_dir(), FlockOperation::LockExclusive)?;
        let result = update(config, kind, path, confirmed);
        let unlock = flock(config.launcher_dir(), FlockOperation::Unlock);
        result.and(unlock.map_err(Into::into))
    }
    #[cfg(windows)]
    {
        // Serialize the entire read/modify/publish sequence. The private
        // replacement takes its own directory writer lease at publication.
        let directory = config.private_directory()?;
        let _approval = Lease::try_acquire(&directory, &Name::text(WRITER)?, Mode::Exclusive)
            .map_err(sharing_as_would_block)?
            .ok_or(io::ErrorKind::WouldBlock)?;
        update(config, kind, path, confirmed)
    }
}

fn update(config: &Root, kind: RootKind, path: &str, confirmed: &Root) -> io::Result<()> {
    let mut approvals = match load(config) {
        Ok(approvals) => approvals,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            BTreeMap::from([("version".into(), Value::Integer(1))])
        }
        Err(error) => return Err(error),
    };
    approvals.insert(kind.field().into(), Value::String(path.into()));
    let roots = bind(config, &approvals)?;
    let bound = roots[kind as usize]
        .as_ref()
        .ok_or(io::ErrorKind::PermissionDenied)?;
    let pin = identity(confirmed)?;
    if identity(bound)? != pin {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    if let Some(field) = pin_field(kind) {
        approvals.insert(field.into(), pin);
    }
    let json = codec::encode_document(&Value::Object(approvals), SHAPE)
        .map_err(|_| io::ErrorKind::InvalidData)?;
    if json.len() as u64 > MAX_BYTES {
        return Err(io::ErrorKind::FileTooLarge.into());
    }
    private::replace(config, FILE, &json)
}

pub(super) fn confirm_and_save(kind: RootKind, path: &str) -> Result<(), Failure> {
    let confirmed = Root::approve(path, None).map_err(approval_error)?;
    let prompt = format!(
        "Approve {path:?} for {} access? Type yes to confirm. ",
        kind.field()
    );
    confirm(&prompt)?;
    let config = private::config_dir(true).map_err(approval_error)?;
    save_confirmed(&config, kind, path, &confirmed).map_err(approval_error)
}

#[cfg(unix)]
fn approval_error(error: io::Error) -> Failure {
    Failure::startup_io(error, Failure::ApprovalDenied)
}

#[cfg(windows)]
fn approval_error(error: io::Error) -> Failure {
    let code = match error.kind() {
        io::ErrorKind::InvalidData => Code::Unverified,
        io::ErrorKind::FileTooLarge => Code::TooLarge,
        io::ErrorKind::WouldBlock | io::ErrorKind::ResourceBusy => Code::Busy,
        io::ErrorKind::StorageFull | io::ErrorKind::QuotaExceeded => Code::LimitExceeded,
        io::ErrorKind::Unsupported | io::ErrorKind::OutOfMemory => Code::Unavailable,
        _ => Code::PermissionDenied,
    };
    Failure::Interface(code)
}

#[cfg(unix)]
pub(in crate::local) fn confirm(prompt: &str) -> Result<(), Failure> {
    if !io::stdin().is_terminal() {
        return Err(Failure::ApprovalConfirmation);
    }
    let terminal_error = |error| Failure::startup_io(error, Failure::ApprovalConfirmation);
    let mut tty = OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")
        .map_err(terminal_error)?;
    tty.write_all(prompt.as_bytes())
        .and_then(|()| tty.flush())
        .map_err(terminal_error)?;
    if !read_confirmation(tty).map_err(terminal_error)? {
        return Err(Failure::ApprovalConfirmation);
    }
    Ok(())
}

#[cfg(unix)]
fn read_confirmation(input: impl Read) -> io::Result<bool> {
    let mut answer = String::new();
    BufReader::new(input)
        .take(ANSWER_BYTES as u64)
        .read_line(&mut answer)?;
    Ok(answer.as_bytes() == CONFIRMATION)
}

#[cfg(windows)]
pub(in crate::local) fn confirm(prompt: &str) -> Result<(), Failure> {
    if !io::stdin().is_terminal() {
        return Err(Failure::Interface(Code::HumanActionRequired));
    }
    let unavailable = |_| Failure::Interface(Code::Unavailable);
    let mut console = PrivateConsole::open_for_approval().map_err(|error| {
        if error.raw_os_error() == Some(6) {
            Failure::Interface(Code::HumanActionRequired) // ERROR_INVALID_HANDLE
        } else {
            unavailable(error)
        }
    })?;
    let cancel = install_console_cancel().map_err(unavailable)?;
    let input = console.begin_input().map_err(unavailable)?;
    input.write_prompt(prompt).map_err(unavailable)?;
    // The console line reader only returns a line after a terminal newline. CR,
    // LF and CRLF represent one logical newline, which consumes one of the four
    // bytes.
    let answer = input
        .read_line(
            ANSWER_BYTES - 1,
            Instant::now() + CONFIRMATION_WAIT,
            Some(cancel),
        )
        .map_err(|error| match error.kind() {
            io::ErrorKind::InvalidData | io::ErrorKind::Interrupted | io::ErrorKind::TimedOut => {
                Failure::Interface(Code::HumanActionRequired)
            }
            _ => unavailable(error),
        })?;
    if answer.as_str().as_bytes() != &CONFIRMATION[..ANSWER_BYTES - 1] {
        return Err(Failure::Interface(Code::HumanActionRequired));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, path::Path};

    #[cfg(unix)]
    use crate::local::fixture_daemon::fixture::TempTree;
    #[cfg(windows)]
    use crate::local::roots::tests::TestTree as TempTree;

    fn config(tree: &Path) -> Root {
        #[cfg(unix)]
        {
            Root::approve(tree.to_str().unwrap(), None)
                .unwrap()
                .create_dir("config")
                .unwrap()
        }
        #[cfg(windows)]
        {
            Root::open_native(tree)
                .unwrap()
                .private_child("config", true)
                .unwrap()
        }
    }

    #[test]
    fn approval_file_includes_the_128_kib_boundary() {
        let tree = TempTree::new();
        let config = config(&tree.0);
        let mut bytes = br#"{"version":1}"#.to_vec();
        for length in [MAX_BYTES - 1, MAX_BYTES, MAX_BYTES + 1] {
            bytes.resize(length as usize, b' ');
            private::replace(&config, FILE, &bytes).unwrap();
            let found = load(&config);
            if length > MAX_BYTES {
                assert_eq!(found.unwrap_err().kind(), io::ErrorKind::FileTooLarge);
            } else {
                assert_eq!(found.unwrap().get("version"), Some(&Value::Integer(1)));
            }
        }
        assert_eq!(fs::read(tree.0.join("config").join(FILE)).unwrap(), bytes);
    }

    #[cfg(unix)]
    #[test]
    fn approval_requires_the_exact_logical_line() {
        for (answer, accepted) in [
            (b"yes\n".as_slice(), true),
            (b"yes", false),
            (b"yes!\n", false),
            (b"yes\r\n", false),
            (b"no\n", false),
            (b" ye\n", false),
            (b"", false),
        ] {
            assert_eq!(read_confirmation(answer).unwrap(), accepted, "{answer:?}");
        }
        let error = read_confirmation(&b"\xff\n"[..]).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }

    #[cfg(windows)]
    #[test]
    fn approval_writer_refuses_incompatible_lease_and_retries() {
        let tree = TempTree::new();
        let config = config(&tree.0);
        let import = tree.0.join("import");
        fs::create_dir(&import).unwrap();
        let path = import.to_str().unwrap();
        let directory = config.private_directory().unwrap();
        let writer = Lease::try_acquire(&directory, &Name::text(WRITER).unwrap(), Mode::Exclusive)
            .unwrap()
            .unwrap();
        let error = save(&config, RootKind::Import, path).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
        assert!(matches!(
            approval_error(error),
            Failure::Interface(Code::Busy)
        ));
        assert_eq!(load(&config).unwrap_err().kind(), io::ErrorKind::NotFound);
        drop(writer);
        save(&config, RootKind::Import, path).unwrap();
        assert_eq!(load(&config).unwrap()["import"].as_str(), Some(path));
    }

    /// Provisioning trusts only the directories confirmed at approval: their
    /// volume serial and 128-bit file ID, checked again at publication.
    #[cfg(windows)]
    #[test]
    fn win_install_pins_volume_serial_and_file_id() {
        use nacre_host::windows::files::{Directory, is_sharing_violation};

        let tree = TempTree::new();
        let config = config(&tree.0);
        let account = Root::open_native(&tree.0).unwrap();
        let data = tree.0.join("data");
        let import = tree.0.join("import");
        drop(account.private_child("data", true).unwrap());
        fs::create_dir(&import).unwrap();
        let check = || -> io::Result<()> {
            let approvals = load(&config)?;
            let [Some(bound_data), Some(bound_import), ..] = bind(&config, &approvals)? else {
                return Err(io::ErrorKind::PermissionDenied.into());
            };
            check_install(&config, &bound_data, &data, &bound_import)
        };

        // A path-only approval from an earlier build grants no install.
        let legacy = BTreeMap::from([
            ("version".to_owned(), Value::Integer(1)),
            (
                "data".to_owned(),
                Value::String(data.to_str().unwrap().into()),
            ),
            (
                "import".to_owned(),
                Value::String(import.to_str().unwrap().into()),
            ),
        ]);
        let Ok(json) = codec::encode_document(&Value::Object(legacy), SHAPE) else {
            panic!("encode a path-only approval");
        };
        private::replace(&config, FILE, &json).unwrap();
        assert_eq!(check().unwrap_err().kind(), io::ErrorKind::PermissionDenied);

        for (kind, path) in [(RootKind::Data, &data), (RootKind::Import, &import)] {
            save(&config, kind, path.to_str().unwrap()).unwrap();
        }
        let approvals = load(&config).unwrap();
        for (field, path) in [("data_identity", &data), ("import_identity", &import)] {
            let identity = Directory::open(path).unwrap().identity();
            let id: String = identity
                .id
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect();
            let pin = format!("{}:{id}", identity.volume_serial);
            assert_eq!(approvals[field].as_str(), Some(pin.as_str()), "{field}");
        }
        check().unwrap();

        // The bound handles keep both directories in place until release.
        let roots = bind(&config, &approvals).unwrap();
        for path in [&data, &import] {
            let error = fs::rename(path, path.with_extension("moved")).unwrap_err();
            assert!(
                error.kind() == io::ErrorKind::PermissionDenied || is_sharing_violation(&error),
                "{error:?}"
            );
        }
        drop(roots);

        // A directory moved into an approved path after release is refused.
        for (path, name) in [(&import, "import"), (&data, "data")] {
            let original = path.with_extension("original");
            fs::rename(path, &original).unwrap();
            drop(account.private_child(name, true).unwrap());
            assert_eq!(check().unwrap_err().kind(), io::ErrorKind::PermissionDenied);
            fs::remove_dir(path).unwrap();
            fs::rename(&original, path).unwrap();
            check().unwrap();
        }
    }
}
