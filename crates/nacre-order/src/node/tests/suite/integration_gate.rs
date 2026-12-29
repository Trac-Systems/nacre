mod integration_gate {
    //! Integration tests compare the vector manifest, coverage records,
    //! benchmark inputs and documented discrepancies with the Python reference.
    //! They also verify that the normal build refuses an unapproved
    //! answer-credit activation.
    use super::super::*;
    use crate::HeaderEnvelope;
    use crate::node::policy1::bridge::Selection;
    use crate::proofs::Settlement;
    use nacre_codec::{HashContext, Network, VarU64, h};
    use nacre_model::{Config, GrowthAxis};
    use nacre_rules::{
        DEFINITION_PATHS, DEFINITION_FILES, GenesisBundle, GenesisDocuments, PoolCommitments,
        Proposal, RuleSet,
    };
    use nacre_scorer::cost::{WorkCost, block_cost};
    use serde_json::{Value, json};
    use std::collections::{BTreeMap, BTreeSet};
    use std::fmt::Write as _;
    use std::path::PathBuf;
    use std::process::Command;

    const UNIT: u128 = 1 << 30;
    const GENERATED: [&str; 2] = ["manifest.json", "coverage.json"];
    const NODE_TESTS: &str = "crates/nacre-order/src/node/tests/suite";
    const SECRET_FIELDS: [&str; 9] = [
        "secret",
        "private_key",
        "signing_key",
        "seed_key",
        "solution",
        "scripted",
        "checker_key",
        "hidden_input",
        "prompt",
    ];

    fn root() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .canonicalize()
            .unwrap()
    }

    fn vectors() -> PathBuf {
        root().join("reference/traces-node")
    }

    fn read_json(path: &Path) -> Value {
        let raw = std::fs::read_to_string(path).unwrap_or_else(|e| panic!("{path:?}: {e}"));
        if path.extension().is_some_and(|e| e == "jsonl") {
            Value::Array(
                raw.lines()
                    .map(|line| serde_json::from_str(line).unwrap())
                    .collect(),
            )
        } else {
            serde_json::from_str(&raw).unwrap()
        }
    }

    fn hex(raw: &[u8]) -> String {
        let mut result = String::with_capacity(raw.len() * 2);
        for byte in raw {
            write!(result, "{byte:02x}").unwrap();
        }
        result
    }

    fn bytes(value: &Value) -> Vec<u8> {
        let (pairs, extra) = value.as_str().unwrap().as_bytes().as_chunks::<2>();
        assert!(extra.is_empty());
        pairs
            .iter()
            .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect()
    }

    /// FIPS 180-4 SHA-256, kept here so the checksums do not share a
    /// library with the Python checker or the vector producers.
    fn sha256(data: &[u8]) -> [u8; 32] {
        const K: [u32; 64] = [
            0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
            0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
            0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
            0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
            0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
            0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
            0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
            0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
            0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
            0xc67178f2,
        ];
        let mut state: [u32; 8] = [
            0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
            0x5be0cd19,
        ];
        let mut message = data.to_vec();
        message.push(0x80);
        while message.len() % 64 != 56 {
            message.push(0);
        }
        message.extend_from_slice(&(data.len() as u64 * 8).to_be_bytes());
        for block in message.as_chunks::<64>().0 {
            let mut w = [0u32; 64];
            for (word, raw) in w.iter_mut().zip(block.as_chunks::<4>().0) {
                *word = u32::from_be_bytes(*raw);
            }
            for i in 16..64 {
                let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
                let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
                w[i] = w[i - 16]
                    .wrapping_add(s0)
                    .wrapping_add(w[i - 7])
                    .wrapping_add(s1);
            }
            let mut v = state;
            for (k, word) in K.iter().zip(w) {
                let [a, b, c, d, e, f, g, hh] = v;
                let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
                let choice = (e & f) ^ (!e & g);
                let t1 = hh
                    .wrapping_add(s1)
                    .wrapping_add(choice)
                    .wrapping_add(*k)
                    .wrapping_add(word);
                let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
                let majority = (a & b) ^ (a & c) ^ (b & c);
                v = [
                    t1.wrapping_add(s0.wrapping_add(majority)),
                    a,
                    b,
                    c,
                    d.wrapping_add(t1),
                    e,
                    f,
                    g,
                ];
            }
            for (word, add) in state.iter_mut().zip(v) {
                *word = word.wrapping_add(add);
            }
        }
        let mut out = [0; 32];
        for (raw, word) in out.as_chunks_mut::<4>().0.iter_mut().zip(state) {
            *raw = word.to_be_bytes();
        }
        out
    }

    fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                walk(&path, out);
            } else {
                out.push(path);
            }
        }
    }

    fn relative(path: &Path, base: &Path) -> String {
        path.strip_prefix(base)
            .unwrap()
            .components()
            .map(|part| part.as_os_str().to_str().unwrap())
            .collect::<Vec<_>>()
            .join("/")
    }

    /// Path, size and SHA-256 of every vector input, sorted by path bytes.
    fn inventory() -> Vec<(String, u64, String)> {
        let base = vectors();
        let mut files = Vec::new();
        walk(&base, &mut files);
        let mut rows: Vec<_> = files
            .iter()
            .map(|path| (relative(path, &base), path))
            .filter(|(name, _)| !GENERATED.contains(&name.as_str()))
            .map(|(name, path)| {
                let raw = std::fs::read(path).unwrap();
                (name, raw.len() as u64, hex(&sha256(&raw)))
            })
            .collect();
        rows.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
        rows
    }

    fn run_python(mode: &str) -> Value {
        let root = root();
        let python = std::env::var_os("NACRE_TEST_PYTHON").unwrap_or_else(|| "python3".into());
        let output = Command::new(python)
            .env("PYTHONPATH", &root)
            .current_dir(root.join("reference/py"))
            .arg("-B")
            .arg("check_node_suite.py")
            .arg(mode)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "Python {mode}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        serde_json::from_slice(&output.stdout).unwrap()
    }

    /// Test function names in source order, `(ignored)` marked, using the
    /// same plain attribute reading the coverage file documents.
    fn rust_tests(source: &str) -> Vec<String> {
        let lines: Vec<&str> = source.lines().collect();
        let mut tests = Vec::new();
        for (i, line) in lines.iter().enumerate() {
            if line.trim() != "#[test]" {
                continue;
            }
            let mut ignored = false;
            for follow in &lines[i + 1..] {
                let follow = follow.trim();
                if follow.starts_with("#[") {
                    ignored |= follow.starts_with("#[ignore");
                    continue;
                }
                let name = follow
                    .split_once("fn ")
                    .map(|(_, rest)| {
                        rest.split(|c: char| !(c.is_alphanumeric() || c == '_'))
                            .next()
                            .unwrap()
                    })
                    .unwrap_or_else(|| panic!("test attribute without fn at line {}", i + 1));
                tests.push(if ignored {
                    format!("{name} (ignored)")
                } else {
                    name.to_owned()
                });
                break;
            }
        }
        tests
    }

    /// Every file compiled through `#[path]` or `include!` in a crate source.
    fn declared_files() -> BTreeSet<PathBuf> {
        let root = root();
        let mut sources = Vec::new();
        for entry in std::fs::read_dir(root.join("crates")).unwrap() {
            let krate = entry.unwrap().path();
            for dir in ["src", "tests"] {
                if krate.join(dir).is_dir() {
                    walk(&krate.join(dir), &mut sources);
                }
            }
        }
        let mut declared = BTreeSet::new();
        for source in sources
            .iter()
            .filter(|p| p.extension().is_some_and(|e| e == "rs"))
        {
            let text = std::fs::read_to_string(source).unwrap();
            for (marker, end) in [("#[path = \"", "\"]"), ("include!(\"", "\")")] {
                for piece in text.split(marker).skip(1) {
                    let Some((target, _)) = piece.split_once(end) else {
                        continue;
                    };
                    if let Ok(path) = source.parent().unwrap().join(target).canonicalize() {
                        declared.insert(path);
                    }
                }
            }
        }
        declared
    }

    #[test]
    fn sha256_matches_fips_examples() {
        for (input, expected) in [
            (
                &b""[..],
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            ),
            (
                b"abc",
                "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            ),
            (
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
                "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
            ),
        ] {
            assert_eq!(hex(&sha256(input)), expected);
        }
        assert_eq!(
            hex(&sha256(&[b'a'; 1_000_000])),
            "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
        );
    }

    #[test]
    fn manifest_pins_every_vector_input_and_expected_value() {
        let base = vectors();
        let manifest = read_json(&base.join("manifest.json"));
        assert_eq!(manifest["group"], "integration_gate");
        let files = inventory();
        let listed: Vec<(String, u64, String)> = manifest["inputs"]
            .as_array()
            .unwrap()
            .iter()
            .map(|row| {
                (
                    row["path"].as_str().unwrap().to_owned(),
                    row["bytes"].as_u64().unwrap(),
                    row["sha256"].as_str().unwrap().to_owned(),
                )
            })
            .collect();
        for (want, have) in listed.iter().zip(&files) {
            assert_eq!(want, have, "first differing vector input");
        }
        assert_eq!(listed.len(), files.len(), "vector inputs added or removed");

        // Each fixture set's SHA256SUMS must agree with the bytes on disk.
        let by_path: BTreeMap<&str, &str> = files
            .iter()
            .map(|(path, _, sum)| (path.as_str(), sum.as_str()))
            .collect();
        for case in ["landings", "transitions"] {
            let sums = std::fs::read_to_string(base.join(case).join("SHA256SUMS")).unwrap();
            for line in sums.lines() {
                let (sum, name) = line.split_once("  ").unwrap();
                assert_eq!(
                    by_path[format!("{case}/{name}").as_str()],
                    sum,
                    "{case}/{name}"
                );
            }
        }

        // Cases cover every input once and their expected public values hold.
        let mut covered = BTreeSet::new();
        for case in manifest["cases"].as_array().unwrap() {
            let name = case["name"].as_str().unwrap();
            for file in case["files"].as_array().unwrap() {
                let file = file.as_str().unwrap();
                assert!(
                    file.starts_with(&format!("{name}/")),
                    "{file} in case {name}"
                );
                assert!(covered.insert(file.to_owned()), "{file} in two cases");
            }
            for row in case["expected"].as_array().unwrap() {
                let data = read_json(&base.join(row[0].as_str().unwrap()));
                let pointer = row[1].as_str().unwrap();
                assert_eq!(data.pointer(pointer), Some(&row[2]), "{} {pointer}", row[0]);
            }
            let readers = case["readers"].as_array().unwrap();
            assert!(!readers.is_empty(), "case {name} has no reader");
            for reader in readers {
                let path = root().join(reader.as_str().unwrap());
                let text = std::fs::read_to_string(&path).unwrap();
                assert!(
                    text.to_lowercase().contains(name),
                    "{path:?} does not name {name}"
                );
            }
            for kind in [&case["kind"], &case["recipe"], &case["source"]] {
                assert!(!kind.as_str().unwrap().is_empty(), "case {name} metadata");
            }
        }
        assert_eq!(covered.len(), files.len(), "inputs outside every case");

        // The existing prepared manifest stays byte-identical.
        let immutable = manifest["immutable"].as_array().unwrap();
        assert_eq!(immutable.len(), 2);
        for row in immutable {
            let raw = std::fs::read(root().join(row["path"].as_str().unwrap())).unwrap();
            assert_eq!(hex(&sha256(&raw)), row["sha256"], "{}", row["path"]);
        }

        // Test-only selectors: the isolated report is no published pin.
        let selectors = &manifest["selectors"];
        assert_eq!(
            (&selectors["test_only"], &selectors["approved"]),
            (&json!(true), &json!(false))
        );
        let report = std::fs::read(base.join("transitions/report.txt")).unwrap();
        let report_id = hex(&h(HashContext::UpgradeSpec, &report));
        assert_eq!(selectors["report"]["upgrade_spec"], report_id.as_str());
        assert_eq!(
            selectors["report"]["sha256"],
            hex(&sha256(&report)).as_str()
        );
        let history = read_json(&base.join("transitions/history.json"));
        assert_eq!(selectors["test_genesis"], history["genesis"]);
        assert_eq!(selectors["default_genesis"], history["default_genesis"]);
        assert_ne!(history["genesis"], history["default_genesis"]);
        let spec = root().join("spec");
        for path in DEFINITION_PATHS.iter().chain(&DEFINITION_FILES) {
            let text = std::fs::read_to_string(spec.join(path)).unwrap();
            assert!(!text.contains(&report_id), "{path} pins the test report");
        }

        // Vectors carry public inputs only.
        for (path, _, _) in &files {
            if !(path.ends_with(".json") || path.ends_with(".jsonl")) {
                continue;
            }
            let text = std::fs::read_to_string(base.join(path)).unwrap();
            for field in SECRET_FIELDS {
                assert!(!text.contains(&format!("\"{field}\":")), "{path}: {field}");
            }
        }
    }

    #[test]
    fn coverage_accounts_for_every_group_test_and_discrepancy() {
        let root = root();
        let coverage = read_json(&vectors().join("coverage.json"));
        let groups = coverage["groups"].as_array().unwrap();
        assert_eq!(groups.len(), 80);
        assert_eq!(groups[79]["group"], "integration_gate");
        let ignored: BTreeSet<&str> = coverage["ignored"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        let declared = declared_files();
        let mut listed_files = BTreeSet::new();
        let extra = json!({ "group": "extra", "files": coverage["extra"] });
        for group in groups.iter().chain([&extra]) {
            let tested = group["files"]
                .as_array()
                .unwrap()
                .iter()
                .any(|row| !row["tests"].as_array().unwrap().is_empty());
            if group["group"] != "extra" {
                assert_eq!(
                    group["status"] == "tests present",
                    tested,
                    "group {} status",
                    group["group"]
                );
            }
            for row in group["files"].as_array().unwrap() {
                let path = row["path"].as_str().unwrap();
                listed_files.insert(path.to_owned());
                let source = std::fs::read_to_string(root.join(path))
                    .unwrap_or_else(|e| panic!("coverage lists missing {path}: {e}"));
                let tests: Vec<&str> = row["tests"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|v| v.as_str().unwrap())
                    .collect();
                if path.ends_with(".rs") {
                    // Only a top-level crate tests/*.rs file is its own target.
                    let parts: Vec<&str> = path.split('/').collect();
                    if parts.len() == 4 && parts[0] == "crates" && parts[2] == "tests" {
                        assert_eq!(row["compiled"], "integration test", "{path}");
                    } else {
                        assert!(
                            declared.contains(&root.join(path).canonicalize().unwrap()),
                            "{path} is not compiled by any crate"
                        );
                        assert!(!row["compiled"].as_array().unwrap().is_empty(), "{path}");
                    }
                    // A listed test may not vanish or become ignored unnoticed.
                    let current = rust_tests(&source);
                    for test in &tests {
                        assert!(
                            current.iter().any(|name| name == test),
                            "{path}: listed test {test} is gone or changed"
                        );
                    }
                    for test in current.iter().filter(|t| t.ends_with(" (ignored)")) {
                        assert!(
                            ignored.contains(format!("{path}::{test}").as_str()),
                            "{path}: {test} is ignored without being accounted"
                        );
                    }
                } else if path.ends_with(".py") {
                    for test in &tests {
                        let method = test.rsplit('.').next().unwrap();
                        assert!(
                            source.contains(&format!("def {method}(")),
                            "{path}: listed test {test} is gone"
                        );
                    }
                }
            }
        }

        // Every node test module listed in the coverage manifest is compiled.
        let mut node_tests = Vec::new();
        walk(&root.join(NODE_TESTS), &mut node_tests);
        for path in node_tests
            .iter()
            .filter(|p| p.extension().is_some_and(|e| e == "rs"))
        {
            assert!(
                declared.contains(&path.canonicalize().unwrap()),
                "{path:?} is not compiled by any crate"
            );
            let name = relative(path, &root);
            assert!(
                listed_files.contains(&name),
                "{name} is missing from coverage"
            );
        }
        let own = groups[79]["files"].as_array().unwrap();
        for file in [
            "crates/nacre-order/src/node/tests/suite/integration_gate.rs",
            "reference/py/check_node_suite.py",
        ] {
            assert!(own.iter().any(|row| row["path"] == file), "coverage manifest lists {file}");
        }

        // Accounted discrepancies still reproduce and nothing else is listed.
        let discrepancies = coverage["discrepancies"].as_array().unwrap();
        let closure = std::fs::read_to_string(root.join(NODE_TESTS).join("proposal_closure.rs")).unwrap();
        let live_definitions = closure
            .contains("DEFINITION_FILES.map(|name| std::fs::read(spec_root.join(name)).unwrap())");
        assert_eq!(
            discrepancies.len(),
            usize::from(live_definitions),
            "accounted discrepancies"
        );
        if live_definitions {
            let row = &discrepancies[0];
            assert_eq!(row["id"], "r2-live-definitions");
            assert_eq!(row["expected"], 24_321_678);
            // The fixture reads current definitions where replay pins frozen copies.
            let changed: Vec<&str> = DEFINITION_FILES
                .iter()
                .zip(DEFINITION_PATHS)
                .filter(|(name, path)| **name != *path)
                .map(|(name, _)| *name)
                .collect();
            assert_eq!(row["documents"], json!(changed));
            for name in changed {
                let spec = root.join("spec");
                assert_ne!(
                    std::fs::read(spec.join(name)).unwrap(),
                    std::fs::read(spec.join("frozen/d24").join(name)).unwrap(),
                    "{name} draft equals its frozen copy"
                );
            }
        }

        // Unmeasured gates and every qualification row stay open.
        for row in coverage["qualification"].as_array().unwrap() {
            assert_eq!(
                (&row["status"], &row["evidence"]),
                (&json!("open"), &Value::Null)
            );
        }
        let gates = coverage["gates"].as_array().unwrap();
        for gate in ["measurement", "qualification"] {
            let row = gates.iter().find(|row| row["gate"] == gate).unwrap();
            assert_eq!(row["status"], "open", "{gate}");
        }
        for timing in ["cold_replay", "warm_scoring"] {
            assert_eq!(
                coverage["benchmarks"]["timing"][timing]["measured"],
                Value::Null
            );
        }
    }

    fn rust_benchmarks() -> Value {
        let launch_config = Config::nacre();
        let launch = WorkCost::new(&launch_config).unwrap();
        let bytes = launch_config.layout_stats().unwrap().encoded_bytes;
        let panel = launch_config.worst_panel_work().unwrap();
        let service = launch_config.service_work().unwrap();
        let five = block_cost(&[panel; 5], 4096).unwrap();
        let mut wider_config = launch_config
            .grown(None, GrowthAxis::Residual, 768)
            .unwrap();
        let wider_panel = wider_config.worst_panel_work().unwrap();
        let wider_service = wider_config.service_work().unwrap();
        for layer in wider_config
            .layers
            .iter_mut()
            .chain([&mut wider_config.mtp])
        {
            layer.h = wider_config.h;
        }
        // 10:556-567 boundary sums over the spec's two panel and service literals.
        let (small, wide) = (
            (131_437_182_843_904_u128, 16_339_945_549_728_u128),
            (140_367_509_847_040_u128, 25_270_272_552_864_u128),
        );
        let attempt = small.0 + wide.0 + 16_983 * UNIT;
        let prices = read_json(&vectors().join("prices/prices.json"));
        let first = &prices["launch_first"];
        json!({
            "units": "raw work units unless named bytes",
            "launch": {
                "position_1": launch.position(1).unwrap(),
                "load_and_manifest": launch.cold(bytes).unwrap(),
                "worst_panel": panel,
                "service_32767": service,
                "warm_charge_4000x251": 4000 * launch.prefix(251).unwrap(),
                "two_panels_4095_positions": block_cost(&[panel; 2], 4095).unwrap(),
                "four_panels_4096_positions": block_cost(&[panel; 4], 4096).unwrap(),
                "five_panels_4096_positions": five,
                "five_pass_headroom": 720_000_000_000_000 - five,
            },
            "wider_residual": {
                "worst_panel": wider_panel,
                "service_32767": wider_service,
                "launch_and_child_1212_positions": block_cost(&[panel, wider_panel], 1212).unwrap(),
                "forward_reserve": block_cost(&[wider_panel; 2], 1).unwrap() + wider_service,
            },
            "all_768": {
                "parameters": wider_config.layout_stats().unwrap().parameters,
                "worst_panel": wider_config.worst_panel_work().unwrap(),
            },
            "migration_boundary": {
                "positions": 16_983,
                "attempt": attempt,
                "loss_forward": attempt + 2 * small.0 + UNIT + small.1,
                "success_forward": attempt + 2 * wide.0 + UNIT + wide.1,
                "arithmetic_only": true,
            },
            "policy1_launch": {
                "source": "prices/prices.json /launch_first",
                "regular_work": first["regular_work"],
                "build_work": first["build_work"],
                "check_work": first["check_work"],
                "row_bytes": first["row_bytes"],
                "package_bytes": first["package_bytes"],
            },
        })
    }

    #[test]
    fn benchmark_inputs_and_checksums_agree_with_python() {
        let coverage = read_json(&vectors().join("coverage.json"));
        let python = run_python("--emit");
        let rust = rust_benchmarks();
        for (group, values) in rust.as_object().unwrap() {
            assert_eq!(
                &coverage["benchmarks"][group], values,
                "coverage benchmarks {group}"
            );
            assert_eq!(
                &python["benchmarks"][group], values,
                "Python benchmarks {group}"
            );
        }
        // The 03 and 10 literals the benchmark inputs reproduce.
        for (pointer, expected) in [
            ("/launch/position_1", 210_436_448_u128),
            ("/launch/load_and_manifest", 9_011_284_500_480),
            ("/launch/worst_panel", 131_437_182_843_904),
            ("/launch/warm_charge_4000x251", 211_859_367_552_000),
            ("/launch/two_panels_4095_positions", 267_271_338_457_088),
            ("/launch/four_panels_4096_positions", 530_146_777_886_720),
            ("/launch/five_panels_4096_positions", 661_583_960_730_624),
            ("/launch/five_pass_headroom", 58_416_039_269_376),
            ("/wider_residual/worst_panel", 156_006_672_432_128),
            ("/wider_residual/service_32767", 18_964_578_127_264),
            (
                "/wider_residual/launch_and_child_1212_positions",
                288_745_230_366_720,
            ),
            ("/wider_residual/forward_reserve", 330_978_996_733_344),
            ("/all_768/parameters", 824_008_064),
            ("/all_768/worst_panel", 192_232_104_852_480),
            ("/migration_boundary/attempt", 290_040_050_087_936),
            ("/migration_boundary/loss_forward", 569_255_435_067_296),
            ("/migration_boundary/success_forward", 596_046_416_076_704),
        ] {
            assert_eq!(
                rust.pointer(pointer),
                Some(&json!(expected)),
                "spec literal {pointer}"
            );
        }
        let checksums: BTreeMap<String, String> = inventory()
            .into_iter()
            .map(|(path, _, sum)| (path, sum))
            .collect();
        assert_eq!(
            python["inputs"],
            json!(checksums),
            "Python and Rust SHA-256 of the vectors"
        );
        assert_eq!(
            python["refusal"]["bridge"],
            "no approved answer credit activation"
        );
        assert_eq!(
            python["refusal"]["isolated_definition"],
            "10 §2.1 unsupported predecessor definitions"
        );
        let history = read_json(&vectors().join("transitions/history.json"));
        assert_eq!(
            python["refusal"]["default_genesis"],
            history["default_genesis"]
        );
        assert_eq!(
            python["selectors"],
            read_json(&vectors().join("manifest.json"))["selectors"]
        );
    }

    /// A line that installs an exam approval or reaches the test setters.
    fn writes_approval(line: &str) -> bool {
        let t = line.trim();
        ((t.contains("exam_definition =") || t.contains("counterpart_pins =")) && !t.contains("=="))
            || (t.starts_with("exam_definition:") && !t.starts_with("exam_definition: Option<"))
            || (t.starts_with("counterpart_pins:")
                && !t.starts_with("counterpart_pins: Arc<BTreeMap"))
            || t.contains("set_test_exam_")
            || t.contains("bridge::Definition {")
            || t.contains("bridge::Approval {")
    }

    /// Each approval write must sit in a function marked exactly `#[cfg(test)]`.
    fn test_only_writes(source: &str, path: &str) -> usize {
        let lines: Vec<&str> = source.lines().collect();
        let mut count = 0;
        for (i, line) in lines.iter().enumerate().filter(|(_, l)| writes_approval(l)) {
            let function = (0..=i)
                .rev()
                .find(|&j| {
                    let t = lines[j].trim_start();
                    t.starts_with("fn ") || t.contains(" fn ")
                })
                .unwrap_or_else(|| panic!("{path}:{}: approval write outside a function", i + 1));
            let test_only = lines[..function]
                .iter()
                .rev()
                .take_while(|l| {
                    let t = l.trim();
                    t.starts_with("#[") || t.starts_with("///")
                })
                .any(|l| l.trim() == "#[cfg(test)]");
            assert!(
                test_only,
                "{path}:{}: approval write reachable outside tests: {line}",
                i + 1
            );
            count += 1;
        }
        count
    }

    fn production_sources() -> Vec<(String, String)> {
        let root = root();
        let mut files = Vec::new();
        for entry in std::fs::read_dir(root.join("crates")).unwrap() {
            let src = entry.unwrap().path().join("src");
            if src.is_dir() {
                walk(&src, &mut files);
            }
        }
        files
            .iter()
            .filter(|p| p.extension().is_some_and(|e| e == "rs"))
            .map(|p| relative(p, &root))
            .filter(|p| !p.contains("/tests/") && !p.ends_with("/tests.rs"))
            .map(|p| (std::fs::read_to_string(root.join(&p)).unwrap(), p))
            .map(|(text, p)| (p, text))
            .collect()
    }

    #[test]
    fn normal_build_refuses_unapproved_activation() {
        // Production parameter and genesis paths.
        assert!(!ParameterTable::default().outcome_enabled());
        assert_eq!(
            OrderParameters::from_table(&ParameterTable::active()),
            Err(nacre_codec::Error::InvalidValue(
                "no approved answer credit activation"
            ))
        );
        let pinned = GenesisDocuments::pinned().unwrap();
        let catalog = tiny_genesis::objects();
        let base = vectors();
        let history = read_json(&base.join("transitions/history.json"));
        let table = ParameterTable::private_tiny();
        let order = OrderParameters::from_table(&table).unwrap();
        let first = HeaderEnvelope::decode_bounded(&bytes(&history["first"]["header"]), &order)
            .unwrap()
            .fields()
            .clone();
        let pool = catalog.get("Pool", &first.pool).unwrap().wire();
        let suites = catalog.get("Suites", &first.guards).unwrap().wire();
        let pools = PoolCommitments::from_raw(pool, suites).unwrap();
        let build = |network: u32, documents: &GenesisDocuments, table: &ParameterTable| {
            GenesisBundle::build(
                Network::from_id(network).unwrap(),
                1_800_000_000_000,
                nacre_model::Profile::NacreTiny,
                documents,
                table,
                pools,
            )
        };
        let default = build(net().network_id(), &pinned, &table).unwrap();
        assert_eq!(hex(&default.genesis.hash()), history["default_genesis"]);
        assert_eq!(default.rules.bridge, None);
        let error = build(net().network_id(), &pinned, &ParameterTable::active())
            .err()
            .unwrap();
        assert!(error.to_string().contains("answer credit at genesis"));

        // The mined bridge posting with its authentic predecessor rules.
        let spec = root().join("spec");
        let mut definitions =
            DEFINITION_PATHS.map(|path| std::fs::read(spec.join(path)).unwrap());
        definitions[10] = bytes(&history["definition_10"]);
        let documents = GenesisDocuments::from_raw(
            &std::fs::read(spec.join("README.md")).unwrap(),
            definitions.each_ref().map(Vec::as_slice),
        )
        .unwrap();
        let isolated = build(first.network, &documents, &table).unwrap();
        assert_eq!(hex(&isolated.genesis.hash()), history["genesis"]);
        let post = &history["cases"]["prepared"]["post"];
        let envelope = HeaderEnvelope::decode_bounded(&bytes(&post["header"]), &order).unwrap();
        let settlement = Settlement::with_envelope_parameters(&envelope, &table).unwrap();
        let tx_proof = bytes(&post["tx"]);
        let id = nacre_replay::parse_hash(post["id"].as_str().unwrap()).unwrap();
        let signed = settlement.verify_tx(&tx_proof, id, 0).unwrap();
        assert_eq!(signed.tags(), &[50]);
        let mut wire = nacre_codec::Reader::new(&signed.core[103..]);
        assert_eq!(VarU64::decode(&mut wire).unwrap().0, 1);
        assert_eq!(u8::decode(&mut wire).unwrap(), 50);
        let proposal = Proposal::decode(&mut wire).unwrap();
        let next = history["active_objects"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|row| row["kind"] == 41)
            .map(|row| RuleSet::decode_exact(&bytes(&row["nbe"])).unwrap())
            .find(|rules| rules.hash() == proposal.successor)
            .unwrap();
        assert!(next.bridge.is_some());
        assert_eq!(next.predecessor, isolated.rules.hash());
        assert_eq!(proposal.base, isolated.rules.hash());
        proposal.check_successor(&next).unwrap();
        assert!(matches!(
            Selection::from_predecessor(None, None, &proposal, &isolated.rules, &next),
            Err(Failure::Invalid("no approved answer credit activation"))
        ));
        let mut ordinary = next.clone();
        ordinary.bridge = None;
        assert!(
            Selection::from_predecessor(None, None, &proposal, &isolated.rules, &ordinary)
                .unwrap()
                .registry()
                .is_none()
        );

        // Nothing outside tests can install an approval or reach the setters.
        let upgrade = "crates/nacre-order/src/node/upgrade.rs";
        let mut writes = 0;
        for (path, text) in production_sources() {
            let found = test_only_writes(&text, &path);
            assert!(
                found == 0 || path == upgrade,
                "{path} writes an exam approval"
            );
            writes += found;
            if path.ends_with("node/policy1/bridge.rs") {
                assert_eq!(text.matches("Approval {").count(), 1, "{path}");
                assert_eq!(text.matches("Definition {").count(), 1, "{path}");
                assert!(!text.contains("fixture-replay"), "{path}");
            }
            if path.starts_with("crates/nacre/") {
                assert!(!text.contains("policy1::bridge"), "{path}");
            }
        }
        assert!(writes >= 5, "the test-only approval setters moved");
        // The binary enables the fixture feature only for its own tests.
        let manifest = std::fs::read_to_string(root().join("crates/nacre/Cargo.toml")).unwrap();
        let (dependencies, dev) = manifest.split_once("[dev-dependencies]").unwrap();
        assert!(!dependencies.contains("fixture-replay"));
        assert!(dev.contains("features = [\"fixture-replay\"]"));
    }
}
