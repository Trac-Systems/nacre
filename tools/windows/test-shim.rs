//! Test-only Bare launcher. Build explicitly with rustc into the fixture's
//! bundle. The real runtime and the local bootstrap list are adjacent files.

use std::{
    env,
    fs::{File, OpenOptions},
    io::{self, Read, Write},
    net::SocketAddr,
    path::Path,
    process::Command,
};

const DOMAIN_PACKET_BYTES: usize = 208;
const BOOTSTRAP_COUNT: usize = 64;
// Bracketed IPv6 with a scope ID and port fits in this many ASCII bytes.
const BOOTSTRAP_BYTES: usize = BOOTSTRAP_COUNT * 64;

fn bootstrap(bundle: &Path) -> io::Result<String> {
    let mut list = String::new();
    File::open(bundle.join("test-bootstrap"))?
        .take(BOOTSTRAP_BYTES as u64 + 1)
        .read_to_string(&mut list)?;
    let bootstrap = list.trim();
    if list.len() > BOOTSTRAP_BYTES
        || bootstrap.split(',').count() > BOOTSTRAP_COUNT
        || !bootstrap.split(',').all(|address| {
            address
                .parse::<SocketAddr>()
                .is_ok_and(|address| address.ip().is_loopback() && address.port() != 0)
        })
    {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(bootstrap.to_owned())
}

fn domain() -> io::Result<String> {
    let required = |key| env::var(key).map_err(|_| io::ErrorKind::InvalidData);
    let framed = required("NACRE_SIDECAR_DOMAINS_0")?;
    if required("NACRE_SIDECAR_DOMAINS_COUNT")? != "1"
        || !(8..=2 * (4 + DOMAIN_PACKET_BYTES)).contains(&framed.len())
        || framed.len() % 2 != 0
        || !framed
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(io::ErrorKind::InvalidData.into());
    }
    // One little-endian domain count followed by that packet's byte length.
    let low = u8::from_str_radix(&framed[4..6], 16).map_err(|_| io::ErrorKind::InvalidData)?;
    let high = u8::from_str_radix(&framed[6..8], 16).map_err(|_| io::ErrorKind::InvalidData)?;
    let size = usize::from(u16::from_le_bytes([low, high]));
    let packet = &framed[8..];
    if !framed.starts_with("0100") || size == 0 || size * 2 != packet.len() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(packet.to_owned())
}

fn main() -> io::Result<()> {
    let executable = env::current_exe()?;
    let bundle = executable.parent().ok_or(io::ErrorKind::InvalidInput)?;
    let bootstrap = bootstrap(bundle)?;
    let domain = domain()?;
    let data = env::var_os("NACRE_SIDECAR_DATA_DIR").ok_or(io::ErrorKind::InvalidInput)?;
    let marker = Path::new(&data).join("test-domain");
    let mut marker = OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(marker)?;
    writeln!(marker, "{domain}")?;
    drop(marker);

    let mut command = Command::new(bundle.join(format!("real-bare{}", env::consts::EXE_SUFFIX)));
    command
        .args(env::args_os().skip(1))
        .env("NACRE_SIDECAR_BOOTSTRAP", bootstrap)
        .env("NACRE_SIDECAR_LOCAL_ONLY", "1");
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        Err(command.exec())
    }
    #[cfg(windows)]
    {
        // The fixture supervisor owns the job for both processes.
        let status = command.status()?;
        std::process::exit(status.code().ok_or(io::ErrorKind::InvalidData)?);
    }
}
