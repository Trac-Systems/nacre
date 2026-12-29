use super::super::*;
use serde_json::json;
use std::fmt::Write as _;
use std::io::Write as _;
use std::process::Command;

fn hex(bytes: &[u8]) -> String {
    let mut result = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(result, "{byte:02x}").unwrap();
    }
    result
}

#[test]
fn rust_produced_blocks_replay_in_a_fresh_python_history() {
    let dir = Temp::new();
    let mut builder = dir.current_node();
    let genesis = builder.tip().release.block_id;
    let trace_path = dir.0.join("t5.jsonl");
    let mut trace = std::fs::File::create(&trace_path).unwrap();
    writeln!(
        trace,
        "{}",
        json!({"version": 1, "genesis": hex(&genesis), "start": hex(&genesis)})
    )
    .unwrap();

    let mut ancestry = 6u16.encode_to_vec();
    ancestry.extend(genesis);
    ancestry.push(2);
    let payout = [0x73; 32];
    for height in 1..=2 {
        let parent = builder.read(Select::Head).unwrap().snapshot();
        let time_ms = 1_800_000_000_000 + 600_000 * height;
        let (mut input, _, key) = builder
            .prepare_empty_block(parent, payout, time_ms)
            .unwrap();
        let header =
            crate::work::mine_for_test(BlockHeader::decode_exact(&input.header).unwrap(), &key);
        input.header = header.encode_to_vec();
        let id = builder.stage(input.clone()).unwrap();
        builder.follow([]).unwrap();
        let head = builder.read(Select::Head).unwrap();
        assert_eq!((head.at().height, head.at().block_id), (height, id));
        let state = head.ledger().state().encode_to_vec();
        ancestry.extend(&input.header);
        let mut record = json!({
            "header": hex(&input.header),
            "body": hex(&input.body),
            "id": hex(&id),
            "state": hex(&state),
            "comparisons": [],
        });
        if height == 2 {
            record["ancestry"] = json!([0, hex(&ancestry)]);
        }
        writeln!(trace, "{record}").unwrap();
    }
    drop(trace);

    let reference = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../reference/py");
    let python = std::env::var_os("NACRE_TEST_PYTHON").unwrap_or_else(|| "python3".into());
    let mut command = Command::new(python);
    if std::env::var_os("NACRE_RANDOMX_LIB").is_none() {
        let library = format!(
            "{}nacre_randomx{}",
            std::env::consts::DLL_PREFIX,
            std::env::consts::DLL_SUFFIX
        );
        command.env(
            "NACRE_RANDOMX_LIB",
            std::env::current_exe().unwrap().with_file_name(library),
        );
    }
    let output = command
        .arg("-B")
        .arg(reference.join("check_node_trace.py"))
        .arg(&trace_path)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "Python trace replay failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let tip = builder.tip().release.block_id;
    assert_eq!(
        String::from_utf8(output.stdout).unwrap().trim(),
        format!("Checked through height 2 ({})", hex(&tip))
    );
}
