//! The pinned release pair: the approved import copy or the tagged release
//! download, its exact lengths and digests, and the canonical USTAR members
//! in inventory order.

use std::{
    fs::File,
    io::{self, BufReader, Read, Seek, SeekFrom, Write},
    path::Path,
};

use nacre_founding::bundle::{BUNDLE_NAME, Inventory, MAX_INVENTORY_BYTES, Role, catalog_kind};
use sha2::{Digest, Sha256};

use crate::failure::Failure;

use super::{
    super::{manifest::schema::Code, roots::Root},
    BUNDLE_ASSET, INVENTORY_ASSET, Record, hex,
};

const BLOCK: usize = 512;

/// The two assets, each checked against its pinned length and SHA-256 and
/// rewound for reading.
pub(super) struct Pair {
    pub bundle: File,
    pub inventory: Inventory,
}

fn unverified() -> Failure {
    Code::Unverified.into()
}

/// Hash an open asset to its end within `length + 1` bytes.
fn pinned(file: &mut File, length: u64, sha256: &[u8; 32]) -> Result<(), Failure> {
    file.seek(SeekFrom::Start(0)).map_err(Failure::input_io)?;
    let mut digest = Sha256::new();
    let mut read = 0u64;
    let mut buffer = vec![0; 1 << 16];
    let mut limited = (&mut *file).take(length + 1);
    loop {
        let count = match limited.read(&mut buffer) {
            Ok(0) => break,
            Ok(count) => count,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(Failure::input_io(error)),
        };
        read += count as u64;
        digest.update(&buffer[..count]);
    }
    if read != length || digest.finalize().as_slice() != sha256 {
        return Err(unverified());
    }
    file.seek(SeekFrom::Start(0)).map_err(Failure::input_io)?;
    Ok(())
}

/// Check both assets before parsing either, then the inventory's own claims.
pub(super) fn check_pair(
    mut bundle: File,
    mut inventory: File,
    record: &Record,
) -> Result<Pair, Failure> {
    pinned(&mut bundle, record.bundle_bytes, &record.bundle_sha256)?;
    pinned(
        &mut inventory,
        record.inventory_bytes,
        &record.inventory_sha256,
    )?;
    let mut raw = Vec::new();
    inventory
        .take(MAX_INVENTORY_BYTES + 1)
        .read_to_end(&mut raw)
        .map_err(Failure::input_io)?;
    if raw.len() as u64 != record.inventory_bytes {
        return Err(unverified());
    }
    let inventory = Inventory::parse(&raw).map_err(|_| unverified())?;
    if inventory.genesis != hex(&record.genesis)
        || inventory.source_revision != hex(&record.source_revision)
    {
        return Err(Code::WrongBranch.into());
    }
    Ok(Pair { bundle, inventory })
}

/// The pair staged by the owner under `network-<target-genesis>/` in the
/// approved import root, if that directory exists.
pub(super) fn from_import(import: &Root, record: &Record) -> Result<Option<Pair>, Failure> {
    let member = format!("network-{}", hex(&record.genesis));
    let dir = match import.open_dir(&member) {
        Ok(dir) => dir,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(Failure::input_io(error)),
    };
    let bundle = dir.open_read(BUNDLE_ASSET).map_err(Failure::input_io)?;
    let inventory = dir.open_read(INVENTORY_ASSET).map_err(Failure::input_io)?;
    check_pair(bundle, inventory, record).map(Some)
}

/// One canonical USTAR header: a regular file under its exact name and
/// size, with a valid checksum. Archive modes, owners and times are ignored.
fn check_header(header: &[u8; BLOCK], name: &str, size: u64) -> bool {
    let field = |start: usize, len: usize| &header[start..start + len];
    let name_bytes = name.as_bytes();
    if name_bytes.len() >= 100
        || field(0, name_bytes.len()) != name_bytes
        || field(name_bytes.len(), 100 - name_bytes.len())
            .iter()
            .any(|&byte| byte != 0)
    {
        return false;
    }
    // Eleven octal digits and a NUL, the only size form the writer uses.
    let size_field = field(124, 12);
    if size_field[11] != 0 || format!("{size:011o}").as_bytes() != &size_field[..11] {
        return false;
    }
    if header[156] != b'0'
        || field(157, 100).iter().any(|&byte| byte != 0)
        || field(257, 8) != b"ustar\x0000"
        || field(345, 155).iter().any(|&byte| byte != 0)
    {
        return false;
    }
    // The checksum counts its own field as spaces: six octal digits, NUL, space.
    let sum: u64 = header
        .iter()
        .enumerate()
        .map(|(i, &byte)| {
            if (148..156).contains(&i) {
                32
            } else {
                u64::from(byte)
            }
        })
        .sum();
    format!("{sum:06o}\0 ").as_bytes() == field(148, 8)
}

fn read_exact(reader: &mut impl Read, buffer: &mut [u8]) -> Result<(), Failure> {
    reader.read_exact(buffer).map_err(|error| {
        if error.kind() == io::ErrorKind::UnexpectedEof {
            unverified()
        } else {
            Failure::input_io(error)
        }
    })
}

/// Stream every inventory member, once each and in inventory order, into
/// `out` under its name below `founding/`. Each member's role, listed kind,
/// bound, length and SHA-256 must hold. The archive ends with exactly two
/// zero blocks and nothing after them.
pub(super) fn extract(pair: &mut Pair, out: &Root) -> Result<(), Failure> {
    pair.bundle
        .seek(SeekFrom::Start(0))
        .map_err(Failure::input_io)?;
    let mut reader = BufReader::with_capacity(1 << 16, &mut pair.bundle);
    let mut header = [0u8; BLOCK];
    let mut buffer = vec![0u8; 1 << 16];
    for entry in &pair.inventory.files {
        let role = Role::of(&entry.name).map_err(|_| unverified())?;
        let kind_matches = match role.kind() {
            Some(kind) => kind == entry.kind,
            None => catalog_kind(&entry.kind).is_some(),
        };
        if !kind_matches || entry.length > role.max_length(&entry.kind) {
            return Err(unverified());
        }
        read_exact(&mut reader, &mut header)?;
        let name = format!("{BUNDLE_NAME}/{}", entry.name);
        if !check_header(&header, &name, entry.length) {
            return Err(unverified());
        }
        let mut file = out.create_private(&entry.name).map_err(output_io)?;
        let mut digest = Sha256::new();
        let mut left = entry.length;
        while left > 0 {
            let count = left.min(buffer.len() as u64) as usize;
            read_exact(&mut reader, &mut buffer[..count])?;
            digest.update(&buffer[..count]);
            file.write_all(&buffer[..count]).map_err(output_io)?;
            left -= count as u64;
        }
        // The extracted copy is temporary: an interrupted preparation
        // starts again, and only the staged inputs are flushed.
        if hex(digest.finalize().as_slice()) != entry.sha256 {
            return Err(unverified());
        }
        let padding = (BLOCK - (entry.length as usize % BLOCK)) % BLOCK;
        read_exact(&mut reader, &mut buffer[..padding])?;
        if buffer[..padding].iter().any(|&byte| byte != 0) {
            return Err(unverified());
        }
    }
    let mut end = [0u8; 2 * BLOCK];
    read_exact(&mut reader, &mut end)?;
    if end.iter().any(|&byte| byte != 0) {
        return Err(unverified());
    }
    let mut extra = [0u8; 1];
    match reader.read(&mut extra) {
        Ok(0) => Ok(()),
        Ok(_) => Err(unverified()),
        Err(error) => Err(Failure::input_io(error)),
    }
}

/// The project release that carries the pinned pair.
const RELEASE: &str = "https://github.com/Trac-Systems/nacre/releases/download/";
/// The only host a release download may redirect to.
const ASSET_HOST: &str = "release-assets.githubusercontent.com";
const MAX_REDIRECTS: usize = 4;
const MAX_ATTEMPTS: usize = 3;
const MAX_REPORT_BYTES: u64 = 16 * 1024;

/// The system curl, never one found on `PATH`.
#[cfg(unix)]
const CURL: &str = "/usr/bin/curl";

/// Bounded, credential-free HTTPS from the tagged project release.
pub(super) struct Release;

/// Whether a redirect target is the release asset host over HTTPS on 443
/// without user information. Quotes, backslashes, spaces and controls are
/// refused so the URL passes through curl's config syntax unchanged.
pub(super) fn redirect_allowed(url: &str) -> bool {
    if url
        .bytes()
        .any(|byte| byte <= b' ' || byte >= 0x7f || byte == b'"' || byte == b'\\')
    {
        return false;
    }
    let Some(rest) = url.strip_prefix("https://") else {
        return false;
    };
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..end];
    if authority.contains('@') || !rest[end..].starts_with('/') {
        return false;
    }
    let host = match authority.split_once(':') {
        Some((host, "443")) => host,
        Some(_) => return false,
        None => authority,
    };
    host == ASSET_HOST
}

/// One request: the status and redirect location from curl's report, with
/// the body written to `out` within `limit` bytes. The URL travels on stdin,
/// never in the arguments.
fn request(url: &str, out: &mut File, limit: u64) -> io::Result<Option<(u16, String)>> {
    use std::process::{Command, Stdio};

    let curl = Path::new(CURL);
    if !curl.is_file() {
        return Ok(None);
    }
    let mut child = Command::new(curl)
        .args([
            "-q",
            "--silent",
            "--globoff",
            "--noproxy",
            "*",
            "--proto",
            "=https",
            "--max-redirs",
            "0",
            "--connect-timeout",
            "30",
            "--max-time",
            "1800",
            "--max-filesize",
            &limit.to_string(),
            "--write-out",
            "%{stderr}%{http_code} %{redirect_url}",
            "--config",
            "-",
        ])
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let mut stdin = child.stdin.take().expect("piped stdin");
    let config = format!("url = \"{url}\"\n");
    let written = stdin.write_all(config.as_bytes());
    drop(stdin);
    let mut stdout = child.stdout.take().expect("piped stdout");
    let mut stderr = child.stderr.take().expect("piped stderr");
    let report = std::thread::spawn(move || {
        let mut raw = Vec::new();
        let _ = (&mut stderr).take(MAX_REPORT_BYTES).read_to_end(&mut raw);
        raw
    });
    out.set_len(0)?;
    out.seek(SeekFrom::Start(0))?;
    let copied = io::copy(&mut (&mut stdout).take(limit + 1), out);
    drop(stdout);
    let status = child.wait()?;
    let report = report.join().unwrap_or_default();
    written?;
    let copied = copied?;
    if !status.success() || copied > limit {
        return Ok(None);
    }
    let report = String::from_utf8(report).map_err(|_| io::ErrorKind::InvalidData)?;
    let (code, location) = report.split_once(' ').unwrap_or((&report, ""));
    let code = code
        .trim()
        .parse::<u16>()
        .map_err(|_| io::ErrorKind::InvalidData)?;
    Ok(Some((code, location.trim().to_owned())))
}

/// Fetch one asset, validating every redirect before following it, and
/// return it only after a final 200 within its pinned length.
fn download(tag: &str, asset: &str, length: u64, dir: &Root) -> Result<Option<File>, Failure> {
    let mut out = dir.create_private(asset).map_err(output_io)?;
    for _ in 0..MAX_ATTEMPTS {
        let mut url = format!("{RELEASE}{tag}/{asset}");
        for _ in 0..=MAX_REDIRECTS {
            match request(&url, &mut out, length).map_err(output_io)? {
                Some((200, _)) => {
                    out.sync_all().map_err(output_io)?;
                    let file = dir.open_read(asset).map_err(output_io)?;
                    return Ok(Some(file));
                }
                Some((301 | 302 | 303 | 307 | 308, location)) if redirect_allowed(&location) => {
                    url = location;
                }
                Some(_) => return Ok(None),
                None => break,
            }
        }
    }
    Ok(None)
}

impl super::transaction::Fetch for Release {
    fn fetch(&self, record: &Record, dir: &Root) -> Result<Option<(File, File)>, Failure> {
        let Some(inventory) = download(&record.tag, INVENTORY_ASSET, record.inventory_bytes, dir)?
        else {
            return Ok(None);
        };
        let Some(bundle) = download(&record.tag, BUNDLE_ASSET, record.bundle_bytes, dir)? else {
            return Ok(None);
        };
        Ok(Some((bundle, inventory)))
    }
}

fn output_io(error: io::Error) -> Failure {
    Failure::required_io(error, Code::Unavailable)
}

#[cfg(test)]
pub(super) mod ustar {
    //! The deterministic writer `packaging/network_release.py` mirrors.

    use super::BLOCK;

    pub(crate) fn header(name: &str, size: u64) -> [u8; BLOCK] {
        let mut header = [0u8; BLOCK];
        header[..name.len()].copy_from_slice(name.as_bytes());
        header[100..108].copy_from_slice(b"0000644\0");
        header[108..116].copy_from_slice(b"0000000\0");
        header[116..124].copy_from_slice(b"0000000\0");
        header[124..136].copy_from_slice(format!("{size:011o}\0").as_bytes());
        header[136..148].copy_from_slice(b"00000000000\0");
        header[148..156].copy_from_slice(b"        ");
        header[156] = b'0';
        header[257..265].copy_from_slice(b"ustar\x0000");
        header[329..337].copy_from_slice(b"0000000\0");
        header[337..345].copy_from_slice(b"0000000\0");
        let sum: u64 = header.iter().map(|&byte| u64::from(byte)).sum();
        header[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
        header
    }

    pub(crate) fn archive(members: &[(String, Vec<u8>)]) -> Vec<u8> {
        let mut out = Vec::new();
        for (name, raw) in members {
            out.extend_from_slice(&header(name, raw.len() as u64));
            out.extend_from_slice(raw);
            out.resize(out.len().div_ceil(BLOCK) * BLOCK, 0);
        }
        out.resize(out.len() + 2 * BLOCK, 0);
        out
    }
}
