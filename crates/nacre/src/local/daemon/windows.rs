//! Windows foreground startup using the pinned data and installed runtime directories.

use nacre_host::windows::files::{Directory, FileIdentity, Name, PinnedFile, ReaderShare};
use std::{
    fs::File,
    io::{Read, Seek, SeekFrom},
};

use super::*;
use crate::bundle::{SidecarDir, executable_windows};

pub(in crate::local) struct PackagedBare {
    runtime: Directory,
    _bare: File,
    image_id: FileIdentity,
    script: PinnedFile,
    manifest: PinnedFile,
    // Drop the cache lease after the directory and file pins.
    bundle: SidecarDir,
}

// Bare loads main.js as an ES module only under this package manifest.
const MANIFEST: &str = "package.json";
const MAX_MANIFEST_BYTES: u64 = 64 * 1024;

impl PackagedBare {
    pub(in crate::local) fn discover(executable: &Path) -> Result<Self, Failure> {
        Self::open(executable).map_err(|error| {
            let code = match error.kind() {
                io::ErrorKind::NotFound | io::ErrorKind::Unsupported => Code::Unavailable,
                _ => Code::Unverified,
            };
            super::super::grants::host_io(error, code)
        })
    }

    fn open(executable: &Path) -> io::Result<Self> {
        if !executable.is_absolute() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let bundle = crate::bundle::sidecar_dir(executable)?;
        let runtime = Directory::open_private(&bundle.path)?;
        let image = Name::text("bare.exe")?;
        let (mut bare, image_id) = executable_windows::pin(&runtime, &bundle.path, &image)?;
        let script = runtime.open_read(&Name::text("main.js")?, ReaderShare::Pinned)?;
        check_image(|offset, bytes| {
            bare.seek(SeekFrom::Start(offset))?;
            bare.read_exact(bytes)
        })?;
        if script.stamp()?.length == 0 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let manifest = runtime.open_read(&Name::text(MANIFEST)?, ReaderShare::Pinned)?;
        check_manifest(&manifest)?;
        Ok(Self {
            runtime,
            _bare: bare,
            image_id,
            script,
            manifest,
            bundle,
        })
    }

    pub(super) fn config(&self, options: Options, storage: &Path) -> SidecarConfig {
        let mut config = SidecarConfig::new(
            self.bundle.path.join("bare.exe"),
            self.bundle.path.join("main.js"),
            storage.join("sidecar"),
        );
        config.home_router = options.home_router;
        config
    }

    pub(super) fn revalidate(&self) -> io::Result<()> {
        self.runtime
            .verify_name(&Name::text("bare.exe")?, self.image_id)?
            .require_single_link()?;
        self.runtime
            .verify_name(&Name::text("main.js")?, self.script.identity())?
            .require_single_link()?;
        self.runtime
            .verify_name(&Name::text(MANIFEST)?, self.manifest.identity())?
            .require_single_link()?;
        Ok(())
    }
}

/// A runtime without the module manifest starts Bare, which then refuses the
/// `import` statements in main.js. Refuse such a package before any storage.
fn check_manifest(manifest: &PinnedFile) -> io::Result<()> {
    let invalid = || io::Error::from(io::ErrorKind::InvalidData);
    let length = manifest.stamp()?.length;
    if length == 0 || length > MAX_MANIFEST_BYTES {
        return Err(invalid());
    }
    let mut bytes = vec![0; usize::try_from(length).map_err(|_| invalid())?];
    manifest.io().read_exact_at(0, &mut bytes)?;
    let fields: serde_json::Value = serde_json::from_slice(&bytes).map_err(|_| invalid())?;
    if fields.get("type").and_then(serde_json::Value::as_str) != Some("module") {
        return Err(invalid());
    }
    Ok(())
}

fn check_image(mut read: impl FnMut(u64, &mut [u8]) -> io::Result<()>) -> io::Result<()> {
    const MACHINE: u16 = if cfg!(target_arch = "aarch64") {
        0xaa64
    } else {
        0x8664
    };
    let invalid = || io::Error::from(io::ErrorKind::InvalidData);
    let mut dos = [0; 64];
    read(0, &mut dos)?;
    if dos[..2] != *b"MZ" {
        return Err(invalid());
    }
    let offset = u32::from_le_bytes(dos[60..].try_into().expect("PE header offset"));
    if offset < dos.len() as u32 {
        return Err(invalid());
    }
    let mut pe = [0; 26];
    read(offset.into(), &mut pe)?;
    let machine = u16::from_le_bytes([pe[4], pe[5]]);
    let flags = u16::from_le_bytes([pe[22], pe[23]]);
    let optional_bytes = u16::from_le_bytes([pe[20], pe[21]]);
    if pe[..4] != *b"PE\0\0"
        || machine != MACHINE
        || flags & (0x0002 | 0x2000) != 0x0002
        || optional_bytes < 2
        || pe[24..] != [0x0b, 0x02]
    {
        return Err(invalid());
    }
    Ok(())
}

pub(super) fn verify_store(data: &super::super::roots::Root, name: &str) -> io::Result<()> {
    let chain = name == "chain";
    let name = Name::text(name)?;
    let directory = match data.directory().open_private_child(&name) {
        Ok(directory) => directory,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    verify_tree(&directory, chain)
}

fn verify_tree(root: &Directory, chain: bool) -> io::Result<()> {
    use nacre_host::windows::files::sharing_as_would_block;

    // The writer can also be holding a publication lease. Check its
    // known name before enumeration so that lease cannot mask Busy.
    if chain {
        match root.open_read(&Name::text("writer")?, ReaderShare::Pinned) {
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(sharing_as_would_block(error)),
        }
    }

    let allowance = nacre_host::available_memory()? / 8;
    let mut pending = Vec::new();
    pending
        .try_reserve_exact(1)
        .map_err(|_| io::ErrorKind::OutOfMemory)?;
    pending.push(root.clone());
    while let Some(directory) = pending.pop() {
        directory.entries(|entry| {
            if matches!(entry.name.to_str(), Some("." | "..")) {
                return Ok(());
            }
            if entry.reparse {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            let name = Name::native(&entry.name)?;
            let evidence = directory.verify_name(&name, entry.identity)?;
            if evidence.directory {
                let demand = (pending.len() as u64 + 1)
                    .checked_mul(size_of::<Directory>() as u64)
                    .ok_or(io::ErrorKind::OutOfMemory)?;
                if demand > allowance {
                    return Err(io::ErrorKind::OutOfMemory.into());
                }
                let child = directory.open_private_child(&name)?;
                if child.identity() != evidence.identity {
                    return Err(io::ErrorKind::InvalidData.into());
                }
                pending
                    .try_reserve_exact(1)
                    .map_err(|_| io::ErrorKind::OutOfMemory)?;
                pending.push(child);
            } else {
                let file = directory
                    .open_read(&name, ReaderShare::Pinned)
                    .map_err(|error| {
                        // The coordinator's live writer has a writable handle. A
                        // pinned reader cannot share it during startup preflight.
                        if chain
                            && directory.identity() == root.identity()
                            && entry.name == "writer"
                        {
                            sharing_as_would_block(error)
                        } else {
                            error
                        }
                    })?;
                if file.identity() != evidence.identity {
                    return Err(io::ErrorKind::InvalidData.into());
                }
            }
            Ok(())
        })?;
    }
    Ok(())
}

#[cfg(nacre_nt1_cli_test)]
pub(super) fn fixture_pending(
    data: &super::super::roots::Root,
    node: &mut Node,
) -> Result<(), Failure> {
    use super::super::obligations::{Enrollment, Kind};

    match private::read(data, "test-launch-pending", 1) {
        Ok(bytes) if bytes == b"1" => {}
        Ok(_) => return Err(Code::Unverified.into()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(input_io(error)),
    }
    let pin = node
        .0
        .read(nacre_order::node::Select::Head)
        .map_err(startup_failure)?;
    node.5.prepare(
        "operator",
        &pin,
        Enrollment {
            id: [21; 32],
            submission: [22; 32],
            kind: Kind::Exam,
            at: pin.at(),
        },
        None,
        b"test pending exam",
    )?;
    Ok(())
}

#[cfg(nacre_nt1_cli_test)]
pub(super) fn fixture_transport(
    data: &super::super::roots::Root,
    config: &mut SidecarConfig,
) -> Result<(), Failure> {
    let bytes = match private::read(data, "test-launch-bootstrap", 256) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(input_io(error)),
    };
    let address = std::str::from_utf8(&bytes).map_err(|_| Code::Unverified)?;
    let bootstrap = address
        .split(',')
        .map(|entry| {
            let address: std::net::SocketAddrV4 = entry.parse().map_err(|_| Code::Unverified)?;
            if !address.ip().is_loopback() || address.port() == 0 {
                return Err(Code::Unverified);
            }
            Ok(address.to_string())
        })
        .collect::<Result<Vec<_>, _>>()?;
    config.local_only = true;
    config.bootstrap = Some(bootstrap);
    Ok(())
}

pub(super) fn start_sidecar(
    data: &super::super::roots::Root,
    config: SidecarConfig,
) -> Result<(Sidecar, TransportStartup), Failure> {
    let started = Instant::now();
    let directory = data.sidecar().map_err(data_root_io)?;
    directory
        .check_writer_path(&config.data_dir)
        .map_err(data_root_io)?;
    let home_router = config.home_router;
    let sidecar = Sidecar::spawn(config).map_err(|error| {
        startup_note(started, format_args!("sidecar spawn failed: {error}"));
        unavailable_io(error)
    })?;
    let spawned = started.elapsed();
    let remaining = transport_startup_remaining(started, Instant::now()).inspect_err(|_| {
        startup_note(started, format_args!("spawn used the transport window"));
    })?;
    let status = receive_transport_mode(&sidecar, home_router, remaining).ok_or_else(|| {
        startup_note(
            started,
            format_args!("no matching transport mode (spawn took {spawned:?})"),
        );
        Code::Unavailable
    })?;
    private::replace(
        &directory,
        "startup.log",
        format!("{}\n", status.text()).as_bytes(),
    )
    .map_err(unavailable_io)?;
    Ok((sidecar, status))
}

// The reply carries only the code. The test CLI also names the start-up step
// and its time on stderr, so a fixture can tell a window from a refusal.
#[cfg(nacre_nt1_cli_test)]
fn startup_note(started: Instant, step: std::fmt::Arguments<'_>) {
    eprintln!(
        "nacre test startup: {step}; {:?} since the sidecar start",
        started.elapsed()
    );
}

#[cfg(not(nacre_nt1_cli_test))]
fn startup_note(_: Instant, _: std::fmt::Arguments<'_>) {}

#[cfg(test)]
mod tests {
    use super::*;
    use nacre_host::windows::lease::{Lease, Mode};

    #[test]
    fn win_store_preflight_reports_busy_before_publication_lease() {
        let path = std::env::temp_dir();
        let parent = Directory::open(&path).unwrap();
        let tag = nacre_crypto::private_sample_word().unwrap();
        let name = Name::text(&format!("nacre-writer-preflight-{tag}")).unwrap();
        let chain = parent.create_private_child(&name).unwrap();
        let publication = Lease::acquire_writer(&chain).unwrap();
        let writer =
            Lease::acquire(&chain, &Name::text("writer").unwrap(), Mode::Exclusive).unwrap();

        let error = verify_tree(&chain, true).unwrap_err();
        assert_eq!(data_root_io(error).details().1, Code::Busy);
        drop(writer);
        let error = verify_tree(&chain, true).unwrap_err();
        assert_eq!(data_root_io(error).details().1, Code::PermissionDenied);
        drop(publication);
        verify_tree(&chain, true).unwrap();
        drop(chain);
        std::fs::remove_dir_all(path.join(name.to_os_string())).unwrap();
    }
}
