// Discovery, inventory checks and coverage of the interface cases on every platform.

use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
    process::{Command, Output, Stdio},
};

use serde_json::{Value, json};

#[path = "../support/action_wire.rs"]
mod action_wire;
#[path = "../ops_matrix/safety_local.rs"]
mod safety_local_checks;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Key<'a> {
    Operation(&'a str),
    Alias(&'a str),
    Control(&'a str),
    Local(&'a str),
    Fixture(&'a str),
}

struct Case {
    name: &'static str,
    covers: &'static [Key<'static>],
    run: Run,
}

/// Every case runs in a fresh test network fixture on both OS families.
type Run = fn(&mut Fixture<'_>, &Value) -> Outcome;

#[derive(Clone, Copy)]
enum Outcome {
    Passed,
    BindSkipped,
    Failed,
}

impl Outcome {
    fn label(self) -> &'static str {
        match self {
            Self::Passed => "passed",
            Self::BindSkipped => "bind skipped",
            Self::Failed => "failed",
        }
    }
}

// build.rs discovers and registers each numbered module in tests/cases.
include!(concat!(env!("OUT_DIR"), "/interface_cases.rs"));

const NACRE: &str = env!("CARGO_BIN_EXE_nacre");

fn clean_command(program: impl AsRef<std::ffi::OsStr>) -> Command {
    let mut command = Command::new(program);
    command.env_clear();
    #[cfg(windows)]
    if let Some(root) = std::env::var_os("SystemRoot") {
        command.env("SystemRoot", root);
    }
    command
}

fn python() -> std::ffi::OsString {
    std::env::var_os("NACRE_TEST_PYTHON").unwrap_or_else(|| {
        if cfg!(windows) {
            "python.exe"
        } else {
            "python3"
        }
        .into()
    })
}

fn inventory() -> Value {
    let output = clean_command(NACRE)
        .args(["--json", "interface", "inventory"])
        .output()
        .expect("run the shipping binary");
    assert!(output.status.success() && output.stderr.is_empty());
    serde_json::from_slice(&output.stdout).expect("shipping inventory JSON")
}

fn c07(document: &Value) -> Output {
    c07_with(document, &[])
}

/// Pipe `document` to the inventory checker, with `env` added to the cleared
/// environment. The checker reads the inventory's bytes itself, and `-X utf8`
/// keeps Python's text streams UTF-8 whatever the Windows code page.
fn c07_with(document: &Value, env: &[(&str, &str)]) -> Output {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut checker = clean_command(python())
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .envs(env.iter().copied())
        .current_dir(root)
        .args([
            "-B",
            "-S",
            "-X",
            "utf8",
            "-c",
            include_str!("../check_interface_inventory.py"),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("start the inventory comparison");
    serde_json::to_writer(checker.stdin.take().unwrap(), document).unwrap();
    checker.wait_with_output().expect("inventory comparison result")
}

fn c07_confirm(document: &Value) {
    let output = c07(document);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn array(document: &Value) -> &[Value] {
    document.as_array().expect("inventory array")
}

fn text(document: &Value) -> &str {
    document.as_str().expect("inventory string")
}

struct Coverage<'a> {
    operations: BTreeMap<&'a str, bool>,
    aliases: BTreeMap<&'a str, &'a str>,
    controls: BTreeSet<&'a str>,
    local: BTreeSet<&'a str>,
    cases: BTreeMap<Key<'a>, Vec<(String, Option<Outcome>)>>,
}

impl<'a> Coverage<'a> {
    fn load(document: &'a Value) -> Self {
        let bindings = &document["data"]["registries"];
        Self {
            operations: array(&bindings["http"]["operations"])
                .iter()
                .map(|row| {
                    (
                        text(&row["name"]),
                        row["handler_registered"].as_bool().unwrap(),
                    )
                })
                .collect(),
            aliases: array(&bindings["cli"]["aliases"])
                .iter()
                .map(|alias| (text(&alias["spelling"]), text(&alias["operation"])))
                .collect(),
            controls: array(&bindings["http"]["controls"])
                .iter()
                .map(|control| text(&control["spelling"]))
                .collect(),
            local: array(&bindings["cli"]["local_entries"])
                .iter()
                .chain(array(&bindings["mcp"]["launchers"]))
                .map(|row| text(&row["spelling"]))
                .chain(array(&bindings["mcp"]["resources"]).iter().map(text))
                .collect(),
            cases: BTreeMap::new(),
        }
    }

    fn register(&mut self, cards: &[(&str, &[Case])]) -> Result<(), String> {
        for (card, cases) in cards {
            if cases.is_empty() {
                return Err(format!("{card} declares no cases"));
            }
            let mut names = BTreeSet::new();
            for case in *cases {
                let id = format!("{card}/{}", case.name);
                if case.name.is_empty() || !names.insert(case.name) || case.covers.is_empty() {
                    return Err(format!("invalid or duplicate case {id}"));
                }
                let mut keys = BTreeSet::new();
                for &key in case.covers {
                    let known = match key {
                        Key::Operation(name) => self.operations.contains_key(name),
                        Key::Alias(name) => self.aliases.contains_key(name),
                        Key::Control(name) => self.controls.contains(name),
                        Key::Local(name) => self.local.contains(name),
                        Key::Fixture(name) => !name.is_empty(),
                    };
                    if !known || !keys.insert(key) {
                        return Err(format!("unknown or duplicate coverage key in {id}"));
                    }
                    self.cases.entry(key).or_default().push((id.clone(), None));
                }
            }
        }
        Ok(())
    }

    fn record(&mut self, card: &str, case: &Case, outcome: Outcome) {
        let id = format!("{card}/{}", case.name);
        for key in case.covers {
            let (_, result) = self
                .cases
                .get_mut(key)
                .unwrap()
                .iter_mut()
                .find(|(name, _)| name == &id)
                .unwrap();
            *result = Some(outcome);
        }
    }

    fn missing(&self) -> Vec<String> {
        let operations = self
            .operations
            .iter()
            .filter(|&(&name, &enabled)| enabled && !self.cases.contains_key(&Key::Operation(name)))
            .map(|(&name, _)| name.to_owned());
        let aliases = self
            .aliases
            .iter()
            .filter(|&(&alias, &name)| {
                self.operations[name] && !self.cases.contains_key(&Key::Alias(alias))
            })
            .map(|(&alias, _)| alias.to_owned());
        let controls = self
            .controls
            .iter()
            .filter(|&&name| !self.cases.contains_key(&Key::Control(name)))
            .map(|&name| name.to_owned());
        operations.chain(aliases).chain(controls).collect()
    }

    fn status(&self, key: Key<'a>, enabled: bool) -> String {
        if enabled {
            self.case_results(key)
                .unwrap_or_else(|| "MISSING CASE".to_owned())
        } else {
            "incomplete (no production owner)".to_owned()
        }
    }

    fn case_results(&self, key: Key<'a>) -> Option<String> {
        self.cases.get(&key).map(|results| {
            results
                .iter()
                .map(|(name, status)| {
                    format!("{name} [{}]", status.map_or("pending", Outcome::label))
                })
                .collect::<Vec<_>>()
                .join(", ")
        })
    }

    fn report(&self) -> String {
        let mut report = String::new();
        self.write_report(&mut report);
        report
    }

    fn write_report(&self, out: &mut String) {
        use std::fmt::Write as _;
        let enabled = self.operations.values().filter(|enabled| **enabled).count();
        writeln!(
            out,
            "Inventory coverage: {enabled}/{} operations enabled, {} aliases, {} HTTP controls",
            self.operations.len(),
            self.aliases.len(),
            self.controls.len()
        )
        .unwrap();
        for (&name, &enabled) in &self.operations {
            writeln!(
                out,
                "operation {name}: {}",
                self.status(Key::Operation(name), enabled)
            )
            .unwrap();
        }
        for (&alias, &name) in &self.aliases {
            writeln!(
                out,
                "alias {alias} -> {name}: {}",
                self.status(Key::Alias(alias), self.operations[name])
            )
            .unwrap();
        }
        for (kind, names, key) in [
            (
                "control",
                &self.controls,
                Key::Control as fn(&'a str) -> Key<'a>,
            ),
            ("local", &self.local, Key::Local),
        ] {
            for &name in names {
                let status = self
                    .case_results(key(name))
                    .unwrap_or_else(|| "incomplete (no case)".to_owned());
                writeln!(out, "{kind} {name}: {status}").unwrap();
            }
        }
        for key in self.cases.keys() {
            if let Key::Fixture(name) = *key {
                writeln!(out, "fixture {name}: {}", self.case_results(*key).unwrap()).unwrap();
            }
        }
    }
}

fn check_discovered_cases(document: &Value) -> Coverage<'_> {
    c07_confirm(document);
    let mut coverage = Coverage::load(document);
    coverage
        .register(CARDS)
        .expect("valid coverage declarations");
    let missing = coverage.missing();
    if !missing.is_empty() {
        println!("{}", coverage.report());
        panic!("required entries missing cases: {}", missing.join(", "));
    }
    coverage
}

#[test]
fn discovered_case_declarations_match_inventory() {
    check_discovered_cases(&inventory());
}

#[test]
fn discovered_cases_cover_enabled_operations_and_aliases() {
    let document = inventory();
    let mut coverage = check_discovered_cases(&document);

    // Allow a focused rerun by its exact case name.
    let selected = match std::env::var("NACRE_TEST_INTERFACE_CASE") {
        Ok(name) => Some(name),
        Err(std::env::VarError::NotPresent) => None,
        Err(err) => panic!("NACRE_TEST_INTERFACE_CASE: {err}"),
    };
    let cases = CARDS
        .iter()
        .flat_map(|&(card, cases)| cases.iter().map(move |case| (card, case)))
        .filter(|&(card, case)| {
            selected
                .as_ref()
                .is_none_or(|name| *name == format!("{card}/{}", case.name))
        })
        .collect::<Vec<_>>();
    if let Some(name) = &selected {
        assert!(!cases.is_empty(), "unknown interface case: {name}");
    }

    let exercise = exerciser(selected.is_some());
    let mut unproven = Vec::new();
    for (card, case) in cases {
        let id = format!("{card}/{}", case.name);
        println!("Running {id}");
        let result = exercise(case, &document);
        match result {
            Outcome::Passed => {}
            Outcome::BindSkipped => {
                assert_eq!(
                    std::env::var("NACRE_TEST_ALLOW_BIND_SKIP").as_deref(),
                    Ok("1")
                );
                println!("Bind unavailable for {id}");
            }
            Outcome::Failed => unproven.push(format!("{id} [{}]", result.label())),
        }
        coverage.record(card, case, result);
    }
    if selected.is_none() {
        print!("{}", coverage.report());
    }
    assert!(
        unproven.is_empty(),
        "interface cases not proven on {}: {}",
        std::env::consts::OS,
        unproven.join(", ")
    );
}

/// Build the fixture binaries once and run each case in a fresh fixture. A
/// focused rerun builds into its own target directory.
fn exerciser(focused: bool) -> impl Fn(&Case, &Value) -> Outcome {
    let binaries = if focused {
        Binaries::build_in(&Path::new(env!("CARGO_TARGET_TMPDIR")).join("interface"))
    } else {
        Binaries::build()
    };
    move |case, document| {
        std::panic::catch_unwind(|| {
            let mut fixture = Fixture::new(&binaries);
            (case.run)(&mut fixture, document)
        })
        .unwrap_or(Outcome::Failed)
    }
}

#[test]
fn nested_cargo_builds_pinned_dependencies_with_this_toolchain() {
    // ff 0.14.0 ships rust-toolchain.toml with 1.85.0, macro_rules_attribute
    // 0.2.3 with 1.78.0. Drop the toolchain this process inherited from Cargo,
    // as a direct run of the test binary has none, so only cargo::command
    // chooses it.
    let tree = fixture::TempTree::new();
    let mut build = cargo::command(&tree.0.join("target"));
    for name in ["RUSTC", "RUSTUP_TOOLCHAIN"] {
        let chosen = build
            .get_envs()
            .any(|(key, value)| key == name && value.is_some());
        if !chosen {
            build.env_remove(name);
        }
    }
    let output = build
        .args(["build", "--locked"])
        .args(["-p", "ff", "-p", "macro_rules_attribute"])
        .output()
        .expect("run Cargo");
    assert!(
        output.status.success(),
        "nested Cargo build: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn error(code: &str) -> Value {
    let (message, hint) = match code {
        "invalid-argument" => (
            "Invalid operation arguments.",
            "Check the declared request fields and value formats.",
        ),
        "unauthenticated" => (
            "Authentication is required.",
            "Attach with an approved local handle.",
        ),
        "permission-denied" => (
            "Permission denied.",
            "Use a handle approved for this operation.",
        ),
        "human-action-required" => ("Human action is required.", "Use the trusted local CLI."),
        "unavailable" => (
            "The local daemon is unavailable.",
            "Start a local Nacre daemon and retry.",
        ),
        "unsupported" => (
            "Command unavailable in this build.",
            "Use an available local command.",
        ),
        "not-found" => ("The requested item was not found.", ""),
        _ => panic!("missing expected error text for {code}"),
    };
    json!({"ok":false,"error":{"code":code,"message":message,"hint":hint,"deadline":null}})
}

#[test]
fn c07_rejects_corrupted_inventory_copies() {
    let baseline = inventory();
    c07_confirm(&baseline);
    let registries = &baseline["data"]["registries"];
    let job = array(&registries["mcp"]["operations"])
        .iter()
        .position(|row| row["job"] == true)
        .unwrap();
    let role = array(&registries["http"]["operations"])
        .iter()
        .position(|row| row["name"] == "serve/stop")
        .unwrap();
    let probes = [
        (
            "schema",
            "/data/schemas/At".to_owned(),
            json!("{network:U}"),
            "test_dictionary_bounds_and_actions",
        ),
        (
            "fee",
            "/data/schemas/Fee".to_owned(),
            json!("{at:At,payer:H,base_rate:A,units:N,tip:A,reserve:A,deposits:A,burn:N}"),
            "test_dictionary_bounds_and_actions",
        ),
        (
            "envelope",
            "/data/response_envelope".to_owned(),
            json!("{ok:true,data:Result}"),
            "test_response_envelope",
        ),
        (
            "job type",
            format!("/data/registries/mcp/operations/{job}/job_result"),
            json!("Account"),
            "test_binding_exports",
        ),
        (
            "permission",
            format!("/data/registries/http/operations/{role}/role"),
            json!("R"),
            "test_binding_exports",
        ),
    ];
    for (name, pointer, replacement, expected_check) in probes {
        let mut copy = baseline.clone();
        let value = copy.pointer_mut(&pointer).unwrap();
        assert_ne!(*value, replacement);
        *value = replacement;
        let output = c07(&copy);
        let diagnostic = String::from_utf8_lossy(&output.stderr);
        assert!(
            !output.status.success() && diagnostic.contains(&format!("FAIL: {expected_check}")),
            "{name} corruption at {pointer}: {diagnostic}"
        );
        println!("Detected {name} corruption at {pointer} in {expected_check}");
    }

    // Allow an exact quote to be checked as soon as the fee owner lands.
    let expected = json!({"ok":true,"data":{
        "at":{"network":1,"fork":0,"height":"0","block_id":"0".repeat(64)},
        "payer":"0".repeat(64),"base_rate":"7","units":"10","tip":"4","reserve":"74","deposits":"0","burn":"70"
    }});
    let mut changed_quote = expected.clone();
    changed_quote["data"]["burn"] = json!("71");
    compare_reply(&expected, &expected).unwrap();
    let mismatch = compare_reply(&changed_quote, &expected).unwrap_err();
    assert!(mismatch.contains("71") && mismatch.contains("70"));
    println!("Detected a changed fee quote at /data/burn (70 -> 71)");
}

/// On Windows a piped stdin is decoded with the ANSI code page
/// unless UTF-8 mode is on. This can garble the `≤` in
/// `nacre dashboard`. Force that decoding on every OS. `PYTHONIOENCODING`
/// outranks `-X utf8`, so this passes only if the checker reads bytes.
#[test]
fn c07_reads_non_ascii_inventory_text_through_a_cp1252_stdin() {
    const CP1252: &[(&str, &str)] = &[("PYTHONIOENCODING", "cp1252")];
    let baseline = inventory();
    let mut texts = Vec::new();
    non_ascii_strings(&baseline, String::new(), &mut texts);
    assert!(
        !texts.is_empty(),
        "the inventory has no non-ASCII text for the checker"
    );
    let output = c07_with(&baseline, CP1252);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    for (pointer, text) in &texts {
        println!("Read {pointer} = {text:?} through a cp1252 stdin");
    }

    // The checker compares that text: its UTF-8 bytes read one byte per character,
    // as a single-byte code page reads them, are refused.
    let mut garbled = baseline.clone();
    for (pointer, text) in &texts {
        *garbled.pointer_mut(pointer).unwrap() =
            Value::String(text.bytes().map(char::from).collect());
    }
    let output = c07_with(&garbled, CP1252);
    let diagnostic = String::from_utf8_lossy(&output.stderr);
    assert!(
        !output.status.success() && diagnostic.contains("FAIL: "),
        "garbled non-ASCII text passed inventory verification: {diagnostic}"
    );
}

/// Collect every string value outside ASCII with its JSON pointer.
fn non_ascii_strings(value: &Value, pointer: String, found: &mut Vec<(String, String)>) {
    match value {
        Value::String(text) if !text.is_ascii() => found.push((pointer, text.clone())),
        Value::Array(items) => {
            for (index, item) in items.iter().enumerate() {
                non_ascii_strings(item, format!("{pointer}/{index}"), found);
            }
        }
        Value::Object(fields) => {
            for (key, item) in fields {
                let key = key.replace('~', "~0").replace('/', "~1");
                non_ascii_strings(item, format!("{pointer}/{key}"), found);
            }
        }
        _ => {}
    }
}

fn compare_reply(actual: &Value, expected: &Value) -> Result<(), String> {
    if actual == expected {
        Ok(())
    } else {
        Err(format!("expected {expected}, received {actual}"))
    }
}

#[test]
fn enabling_an_operation_requires_both_its_own_cases_and_alias_cases() {
    let mut document = inventory();
    let baseline = Coverage::load(&document);
    let (alias, name) = baseline
        .aliases
        .first_key_value()
        .map(|(&alias, &name)| (alias.to_owned(), name.to_owned()))
        .unwrap();
    for row in document["data"]["registries"]["http"]["operations"]
        .as_array_mut()
        .unwrap()
    {
        row["handler_registered"] = (row["name"] == name).into();
    }

    let mut coverage = Coverage::load(&document);
    assert!(coverage.missing().contains(&name));
    assert!(coverage.missing().contains(&alias));
    assert_eq!(coverage.status(Key::Operation(&name), true), "MISSING CASE");
    assert_eq!(
        coverage.status(Key::Operation("serve/stop"), false),
        "incomplete (no production owner)"
    );
    let (&name, _) = coverage.operations.get_key_value(name.as_str()).unwrap();
    coverage.cases.insert(
        Key::Operation(name),
        vec![("c00/operation".into(), Some(Outcome::Passed))],
    );
    let missing = coverage.missing();
    assert!(!missing.iter().any(|entry| entry == name));
    assert!(missing.contains(&alias));
    assert!(missing.iter().any(|entry| entry == "/v1/auth/attach"));
}

#[test]
fn full_error_comparison_rejects_changes_with_the_same_code() {
    let expected = error("permission-denied");
    for (field, replacement) in [
        ("message", json!("changed message")),
        ("hint", json!("changed hint")),
        ("deadline", json!({"changed":true})),
    ] {
        let mut copy = expected.clone();
        copy["error"][field] = replacement;
        assert_eq!(copy["error"]["code"], "permission-denied");
        assert!(
            compare_reply(&copy, &expected).is_err(),
            "accepted changed {field}"
        );
    }
}
