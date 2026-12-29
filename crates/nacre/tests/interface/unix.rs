#[path = "../support/cargo.rs"]
mod cargo;
#[path = "../support/c23.rs"]
mod checked_archive;
#[path = "../support/clients.rs"]
mod clients;
#[path = "../support/daemon_process.rs"]
mod daemon_process;
#[path = "../support/fixture.rs"]
mod fixture;
#[path = "../support/foreground.rs"]
mod foreground;
#[path = "../support/mcp.rs"]
mod mcp;
#[path = "../support/ops_matrix.rs"]
mod matrix;

use clients::{Binaries, Fixture};

include!("coverage.rs");

#[test]
fn private_terminal_driver_keeps_input_and_transcript_separate() {
    let tree = fixture::TempTree::new();
    let executable = clients::python_executable();
    let mut python = Command::new(&executable);
    python
        .env_clear()
        .env("TMPDIR", &tree.0)
        .current_dir(&tree.0);
    let probe = r#"
import os
import sys
assert os.isatty(0) and not os.isatty(1) and not os.isatty(2)
os.write(0, b"Confirm: ")
assert sys.stdin.buffer.readline() == b"fixture-answer\n"
print("confirmed")
print("diagnostic", file=sys.stderr)
"#;
    let result = clients::private_terminal(
        python,
        &executable,
        &["-B", "-S", "-c", probe],
        "Confirm: ",
        "fixture-answer",
    );
    assert_eq!(
        result,
        json!({
            "exit":0, "stdout":"confirmed\n", "stderr":"diagnostic\n", "terminal":"Confirm: "
        })
    );
}
