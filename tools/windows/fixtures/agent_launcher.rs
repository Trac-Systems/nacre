// Built with rustc and the already locked blake3 rlib from the pilot test build.
// The scheduler broker owns the AppContainer and the worker job.
use std::{
    env, fs,
    fs::{File, OpenOptions},
    io::{self, Write},
    os::windows::fs::OpenOptionsExt,
    path::Path,
    thread,
    time::Duration,
};

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetTickCount64() -> u64;
}

fn tick() -> u64 {
    // SAFETY: this reads the system's monotonic millisecond counter.
    unsafe { GetTickCount64() }
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

fn pinned(path: &Path) -> io::Result<File> {
    // Permit other readers, including the image loader, while excluding
    // mutation and deletion for the lifetime of the verification handle.
    OpenOptions::new().read(true).share_mode(1).open(path)
}

fn digest(image: &File) -> io::Result<blake3::Hash> {
    let mut hasher = blake3::Hasher::new();
    hasher.update_reader(image)?;
    Ok(hasher.finalize())
}

fn launch() -> io::Result<()> {
    let entered = tick();
    let arguments: Vec<_> = env::args_os().skip(1).collect();
    let [image, expected, root, millis, proof, port] = arguments.as_slice() else {
        return Err(invalid("expected six probe arguments"));
    };
    let expected = expected
        .to_str()
        .and_then(|hex| blake3::Hash::from_hex(hex).ok())
        .ok_or_else(|| invalid("invalid image digest"))?;
    let millis: u64 = millis
        .to_str()
        .and_then(|value| value.parse().ok())
        .filter(|&value| value != 0)
        .ok_or_else(|| invalid("invalid deadline"))?;
    let proof = proof
        .to_str()
        .filter(|value| {
            value.split_once('/').is_some_and(|(nonce, principal)| {
                blake3::Hash::from_hex(nonce).is_ok() && blake3::Hash::from_hex(principal).is_ok()
            })
        })
        .ok_or_else(|| invalid("invalid principal proof"))?;
    let port: u16 = port
        .to_str()
        .and_then(|value| value.parse().ok())
        .filter(|&value| value != 0)
        .ok_or_else(|| invalid("invalid sentinel port"))?;
    let deadline = entered
        .checked_add(millis)
        .ok_or_else(|| invalid("deadline overflow"))?;
    let executable = env::current_exe()?;
    let base = executable
        .parent()
        .ok_or_else(|| invalid("launcher directory missing"))?;
    let view = Path::new(env!("NACRE_AGENT_FIXTURE_VIEW"));
    let original = pinned(Path::new(image))?;
    let staged_name = option_env!("NACRE_AGENT_FIXTURE_IMAGE").unwrap_or("probe.exe");
    let staged = pinned(&view.join(staged_name))?;
    if digest(&original)? != expected || digest(&staged)? != expected {
        return Err(invalid(
            "the probe image does not match the requested digest",
        ));
    }
    let control = base.join("control");
    let lease = OpenOptions::new()
        .write(true)
        .create_new(true)
        .share_mode(0)
        .open(control.join("lease"))?;
    let root = Path::new(root);
    let mut input = pinned(&root.join("input/token"))?;
    let mut allowed = File::create_new(view.join("input/token"))?;
    io::copy(&mut input, &mut allowed)?;
    drop((allowed, input));
    let stage = control.join("request.tmp");
    let mut request = File::create_new(&stage)?;
    writeln!(request, "{deadline}\n{proof}\n{port}")?;
    drop(request);
    fs::rename(stage, control.join("request"))?;

    let result = base.join("result");
    loop {
        if tick() >= deadline {
            return Err(io::ErrorKind::TimedOut.into());
        }
        if result.join("error").is_file() {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        match fs::read_to_string(result.join("done")) {
            Ok(code) if code == "0" => break,
            Ok(_) => return Err(io::ErrorKind::PermissionDenied.into()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => (),
            Err(error) => return Err(error),
        }
        thread::sleep(Duration::from_millis(5));
    }
    let receipt = fs::read(view.join("output/receipt"))?;
    File::create_new(root.join("output/receipt"))?.write_all(&receipt)?;
    drop((lease, staged, original));
    Ok(())
}

fn main() -> io::Result<()> {
    launch()
}
