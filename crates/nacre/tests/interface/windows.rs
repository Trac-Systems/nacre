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
#[path = "../support/native_helper.rs"]
mod native_helper;
#[allow(
    dead_code,
    reason = "This test exercises the attached terminal exchange."
)]
#[path = "../support/terminal.rs"]
mod terminal;

use clients::{Binaries, Fixture};

include!("coverage.rs");

#[test]
fn private_terminal_driver_keeps_input_and_transcript_separate() {
    use std::path::Path;

    use fixture::TempTree;
    use terminal::windows::{Attachment, run};

    const PROMPT: &str = "Confirm: ";
    let tree = TempTree::new();
    let build = TempTree::build_tree().unwrap();
    let adapter = native_helper::terminal_adapter(&build.0);
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/support/terminal-probe.rs");
    let probe = native_helper::build(&source, &build.0, "terminal-probe").unwrap();
    let outcome = run(
        &tree.command(probe),
        Attachment::Console {
            adapter: &adapter,
            prompt: PROMPT,
        },
        b"fixture-answer\r",
    )
    .unwrap();
    let result = serde_json::to_value(outcome).unwrap();
    let transcript = result["terminal"].as_str().unwrap();
    assert!(transcript.contains(PROMPT.trim_end()), "{result}");
    for private in ["fixture-answer", "confirmed", "diagnostic"] {
        assert!(!transcript.contains(private), "{result}");
    }
    assert_eq!(result["exit"], 0, "{result}");
    assert_eq!(result["stdout"], "confirmed\n", "{result}");
    assert_eq!(result["stderr"], "diagnostic\n", "{result}");
}
