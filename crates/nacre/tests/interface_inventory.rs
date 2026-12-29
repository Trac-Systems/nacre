use std::{path::Path, process::Command};

#[test]
fn rust_registries_match_c07() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let python = std::env::var_os("NACRE_TEST_PYTHON").unwrap_or_else(|| {
        if cfg!(windows) {
            "python.exe"
        } else {
            "python3"
        }
        .into()
    });
    let result = Command::new(python)
        .current_dir(root)
        .args([
            "-B",
            "-S",
            "-c",
            include_str!("check_interface_inventory.py"),
        ])
        .arg(env!("CARGO_BIN_EXE_nacre"))
        .output()
        .expect("run the inventory comparison with Python 3");
    assert!(
        result.status.success(),
        "{}{}",
        String::from_utf8_lossy(&result.stdout),
        String::from_utf8_lossy(&result.stderr),
    );
}
