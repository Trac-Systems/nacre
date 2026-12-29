//! The offline safety cases give the same counts, bytes and work on one
//! scoring worker and on several.

use std::{path::Path, process::Command};

use serde_json::Value;

/// The emitted stages of one case without timing and memory fields.
fn counts(store: &Path, case: &str, workers: usize) -> Vec<Value> {
    let output = Command::new(env!("CARGO_BIN_EXE_nacre-bench"))
        .args(["safety", case, "cpu"])
        .arg(store)
        .arg("--smoke")
        .env("NACRE_SCORE_WORKERS", workers.to_string())
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{case} with {workers} workers: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .map(|line| {
            let mut stage: Value = serde_json::from_str(line).unwrap();
            let fields = stage.as_object_mut().unwrap();
            for timing in ["seconds", "cpu_seconds", "gpu_seconds", "peak_memory_bytes"] {
                fields.remove(timing);
            }
            stage
        })
        .collect()
}

#[test]
fn safety_cases_match_across_worker_counts() {
    if std::env::var_os("NACRE_TEXT_TOKENIZER_DIR").is_none() {
        eprintln!("skipped: NACRE_TEXT_TOKENIZER_DIR is unset");
        return;
    }
    let dir = std::env::temp_dir().join(format!(
        "nacre-safety-workers-{}-{}",
        std::process::id(),
        nacre_crypto::private_sample_word().unwrap()
    ));
    let store = dir.join("store");
    std::fs::create_dir_all(&dir).unwrap();
    let prepared = Command::new(env!("CARGO_BIN_EXE_nacre-bench"))
        .args(["safety", "prepare", "tiny"])
        .arg(&store)
        .arg("worker-counts")
        .output()
        .unwrap();
    assert!(
        prepared.status.success(),
        "{}",
        String::from_utf8_lossy(&prepared.stderr)
    );
    for case in ["full", "sampled", "coverage", "concurrent"] {
        let one = counts(&store, case, 1);
        assert!(!one.is_empty(), "{case}");
        assert_eq!(counts(&store, case, 4), one, "{case}");
    }
    std::fs::remove_dir_all(&dir).unwrap();
}
