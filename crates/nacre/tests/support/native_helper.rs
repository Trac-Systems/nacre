use std::{
    ffi::OsStr,
    io,
    path::{Path, PathBuf},
    process::Command,
};

pub(super) fn build(source: &Path, directory: &Path, name: &str) -> io::Result<PathBuf> {
    let rustc = std::env::var_os("RUSTC").unwrap_or_else(|| OsStr::new("rustc").into());
    let path = directory.join(format!("{name}{}", std::env::consts::EXE_SUFFIX));
    let output = Command::new(rustc)
        .args([
            "--edition=2024",
            "-D",
            "warnings",
            "--crate-name",
            "fixture",
        ])
        .arg(source)
        .arg("-o")
        .arg(&path)
        .output()?;
    if !output.status.success() {
        return Err(io::Error::other(format!(
            "rustc {}: {}",
            source.display(),
            String::from_utf8_lossy(&output.stderr)
        )));
    }
    Ok(path)
}

#[cfg(windows)]
pub(super) fn terminal_adapter(directory: &Path) -> PathBuf {
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/support/terminal-child.rs");
    build(&source, directory, "terminal-child").unwrap()
}
