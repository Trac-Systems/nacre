mod support;

use std::process::Command;

use nacre_bench::Result;
use nacre_store::{Store, StoreCapacity};
use serde_json::Value;

#[test]
fn pilot_storage_fresh_runs_restore_exact_manifest_and_pack() -> Result<()> {
    let root = support::TestDirectory::new("storage")?;
    let path = root.path().join("fresh");
    let run = || {
        Command::new(env!("CARGO_BIN_EXE_nacre-bench"))
            .args([
                "storage",
                "--shape",
                "tiny",
                "--memory-gib",
                "29",
                "--store",
            ])
            .arg(&path)
            .output()
    };
    let output = run()?;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let records = String::from_utf8(output.stdout)?
        .lines()
        .map(serde_json::from_str::<Value>)
        .collect::<serde_json::Result<Vec<_>>>()?;
    let disk = records
        .iter()
        .find(|row| row["stage"] == "storage_capacity")
        .unwrap();
    assert!(disk["available_bytes"].as_u64().unwrap() > 0);
    for case in ["dense_replace", "batch_growth"] {
        let rows = |stage: &str| {
            records
                .iter()
                .filter(|row| row["stage"] == stage && row["result"]["case"] == case)
                .count()
        };
        assert_eq!(rows("replay_apply"), 1);
        assert_eq!(rows("storage_read"), 2);
        assert_eq!(rows("storage_pack"), 2);
        for (stage, without_sync) in [
            ("replay_install", "install_without_sync_seconds"),
            ("replay_rollback", "rollback_without_sync_seconds"),
        ] {
            let record = records
                .iter()
                .find(|row| row["stage"] == stage && row["result"]["case"] == case)
                .unwrap();
            let result = &record["result"];
            let calls = result["durable_sync_calls"].as_u64().unwrap();
            let sync = result["durable_sync_seconds"].as_f64().unwrap();
            let work = result[without_sync].as_f64().unwrap();
            let wall = record["seconds"].as_f64().unwrap();
            println!(
                "{case} {stage}: expected >=4 flushes and 0 < sync <= wall, observed {calls} calls, {sync} sync seconds, {wall} wall seconds"
            );
            assert!(calls >= 4 && sync > 0.0 && work >= 0.0 && sync + work <= wall);
            assert!(record["elapsed_nanoseconds"].as_u64().unwrap() > 0);
        }
        let check = &records
            .iter()
            .find(|row| row["stage"] == "storage_restored_check" && row["result"]["case"] == case)
            .unwrap()["result"];
        assert_eq!(check["manifest_bytes_equal"], true);
        assert_eq!(check["packed_bytes_equal"], true);
    }
    let store = Store::open(&path)?;
    let current = store.current()?.unwrap();
    assert_eq!(current.point.height, 0);
    let manifest = store.read_manifest(current.point.model)?;
    let capacity = store.preflight_install(&manifest)?;
    assert_eq!(capacity.new_chunk_bytes, 0);
    assert_eq!(capacity.new_manifest_bytes, 0);
    check_supply(capacity, "restored release");
    check_supply(
        StoreCapacity {
            new_chunk_bytes: 4096,
            new_manifest_bytes: 512,
            ..capacity
        },
        "stage, manifest and release",
    );
    check_supply(
        StoreCapacity {
            new_chunk_bytes: 8192,
            new_manifest_bytes: 1024,
            ..capacity
        },
        "cumulative stage and manifest plus release",
    );
    let reused = run()?;
    assert!(!reused.status.success());
    assert!(String::from_utf8(reused.stderr)?.contains("cannot create fresh benchmark store"));
    Ok(())
}

fn check_supply(capacity: StoreCapacity, case: &str) {
    let demand = capacity.peak_extra_bytes();
    for (supply, expected) in [(demand - 1, false), (demand, true), (demand + 1, true)] {
        let result = capacity.check_free_bytes(supply);
        println!(
            "{case}: {supply} bytes for {demand} bytes, expected admitted={expected}, observed {result:?}"
        );
        assert_eq!(result.is_ok(), expected);
        if let Err(error) = result {
            assert!(
                matches!(error, nacre_store::Error::Capacity { required, available } if required == demand && available == supply)
            );
        }
    }
}
