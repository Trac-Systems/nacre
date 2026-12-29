use std::cell::Cell;
use std::io::ErrorKind;
use std::path::PathBuf;
use std::process::Command;

use crate::CUDA_SOURCE;

thread_local! {
    pub(super) static FORCE_PORTABLE_WIDE: Cell<Option<bool>> = const { Cell::new(None) };
}

pub(in crate::ffi) fn force_portable_wide() -> bool {
    FORCE_PORTABLE_WIDE.get().unwrap_or_else(|| {
        std::env::var_os("NACRE_CUDA_TEST_PORTABLE_WIDE").is_some_and(|value| value == "1")
    })
}

struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn host_wide_matches_native_i128() {
    let compiler = std::env::var_os("CXX").unwrap_or_else(|| "clang++".into());
    let dir = std::env::temp_dir().join(format!("nacre-cuda-wide-{}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    let scratch = Scratch(dir);
    let source = scratch.0.join("wide_test.cpp");
    let executable = scratch
        .0
        .join(format!("wide_test{}", std::env::consts::EXE_SUFFIX));
    // Both namespaces receive the actual SM80 source. The host shim
    // supplies the CUDA builtins and omits PTX and kernel linkage.
    let cuda = CUDA_SOURCE
        .replace("extern \"C\" ", "")
        .replace("asm volatile(", "asm(");
    let program = include_str!("wide_host.cpp").replace("/* CUDA_SOURCE */", &cuda);
    std::fs::write(&source, program).unwrap();
    let build = Command::new(&compiler)
        .args(["-std=c++17", "-O2"])
        .arg(&source)
        .arg("-o")
        .arg(&executable)
        .output();
    let build = match build {
        Err(error) if error.kind() == ErrorKind::NotFound => {
            let message = format!("host wide qualification requires a C++ compiler ({compiler:?})");
            assert!(
                std::env::var_os("NACRE_CUDA_WIDE_QUALIFY").is_none(),
                "{message}"
            );
            eprintln!("{message}. Skipped.");
            return;
        }
        result => result.unwrap(),
    };
    assert!(
        build.status.success(),
        "host C++ compilation with {compiler:?} failed: {}",
        String::from_utf8_lossy(&build.stderr)
    );
    let run = Command::new(executable).output().unwrap();
    let stdout = String::from_utf8_lossy(&run.stdout);
    println!("{stdout}");
    assert!(
        run.status.success(),
        "host wide comparison failed: {}",
        String::from_utf8_lossy(&run.stderr)
    );
}
