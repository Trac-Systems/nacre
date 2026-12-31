use std::{
    fs,
    path::{Path, PathBuf},
    process::{self, Command, Output},
    sync::atomic::{AtomicU64, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

#[test]
fn inventory_matches_only_the_registered_name() {
    use super::has_owner;
    assert!(has_owner("node/stop"));
    assert!(!has_owner("node/unknown"));
    assert!(!has_owner("NODE/stop"));
    assert!(!has_owner("/v1/node/stop"));
}

// The job lifecycle test covers the authorized agent routes, scoped
// cancellation and request caps.

#[test]
fn test_owners_are_generated_and_checked_against_production_owners() {
    let scratch = Scratch::new();
    let operations = scratch.0.join("src/local/operations");
    let tests = operations.join("test");
    fs::create_dir_all(&tests).unwrap();
    write_owner(&tests.join("status.rs"), "node/status");
    let registry = scratch.check_registration();
    assert!(registry.contains("#[cfg(test)] #[path = \"operations/test/status.rs\"]"));
    assert!(registry.contains("#[cfg(test)] const TEST_OWNERS"));
    assert!(!registry.contains("not(unix)"));
    assert!(
        !scratch
            .0
            .join("target/debug/build")
            .read_dir()
            .unwrap()
            .any(|entry| {
                entry
                    .unwrap()
                    .path()
                    .join("out/nacre.exe.manifest")
                    .exists()
            })
    );

    write_owner(&operations.join("status.rs"), "node/status");
    scratch.check_registration();
    let output = scratch.cargo().arg("--tests").output().unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "{stderr}");
    assert!(
        stderr.contains("duplicate local operation owner"),
        "{stderr}"
    );
}

#[test]
fn cargo_regenerates_on_add_and_remove_and_rejects_duplicate_owners() {
    let scratch = Scratch::new();
    let empty = scratch.check_registration();
    let operations = scratch.0.join("src/local/operations");
    fs::create_dir(&operations).unwrap();
    let zulu = operations.join("zulu.rs");
    let alpha = operations.join("alpha.rs");
    let duplicate = operations.join("duplicate.rs");

    write_owner(&zulu, "node/status");
    let one = scratch.check_registration();
    assert_ne!(one, empty);

    write_owner(&alpha, "chain/head");
    let two = scratch.check_registration();
    assert_ne!(two, one);
    assert!(two.find("alpha.rs").unwrap() < two.find("zulu.rs").unwrap());

    write_owner(&duplicate, "node/status");
    scratch.assert_registration_error("duplicate local operation owner");

    fs::remove_file(duplicate).unwrap();
    assert_eq!(scratch.check_registration(), two);
    fs::remove_file(alpha).unwrap();
    assert_eq!(scratch.check_registration(), one);
    fs::remove_file(zulu).unwrap();
    fs::remove_dir(operations).unwrap();
    assert_eq!(scratch.check_registration(), empty);
}

#[test]
fn rejects_unknown_owners_and_missing_required_owners() {
    let scratch = Scratch::new();
    scratch.require_status_owner(true);
    scratch.assert_registration_error("missing required local operation owner");

    let operations = scratch.0.join("src/local/operations");
    fs::create_dir(&operations).unwrap();
    write_owner(&operations.join("status.rs"), "node/status");
    scratch.check_registration();

    write_owner(&operations.join("typo.rs"), "node/stat");
    scratch.assert_registration_error("undeclared local operation owner");
}

#[test]
fn codec_generation_requires_the_owner_directory() {
    let scratch = Scratch::new();
    fs::remove_dir(scratch.0.join("src/local/owners")).unwrap();
    scratch.assert_registration_error("src/local/owners");
}

#[test]
fn codec_generation_tracks_flat_owner_files_in_sorted_order() {
    let scratch = Scratch::new();
    let owners = scratch.0.join("src/local/owners");
    let alpha = owners.join("alpha.rs");
    let upgrade = owners.join("upgrade.rs");
    fs::write(&upgrade, "").unwrap();
    let one = scratch.check_generated("local_codecs.rs");
    fs::write(&alpha, "").unwrap();
    let two = scratch.check_generated("local_codecs.rs");
    assert!(two.contains("owners/alpha.rs"));
    assert!(two.find("alpha.rs").unwrap() < two.find("upgrade.rs").unwrap());

    let nested = owners.join("upgrade");
    fs::create_dir(&nested).unwrap();
    fs::rename(&upgrade, nested.join("mod.rs")).unwrap();
    scratch.assert_registration_error("unsupported local codec owner layout");

    fs::rename(nested.join("mod.rs"), &upgrade).unwrap();
    fs::remove_dir(nested).unwrap();
    fs::remove_file(alpha).unwrap();
    assert_eq!(scratch.check_generated("local_codecs.rs"), one);
}

fn write_owner(path: &Path, name: &str) {
    fs::write(
        path,
        format!(
            "use super::Registration;\n\
             pub(super) const OWNER: Registration = Registration::new({name:?}, |_| Ok(()));\n"
        ),
    )
    .unwrap();
}

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let sequence = NEXT.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "nacre-registry-{}-{nanos}-{sequence}",
            process::id()
        ));
        fs::create_dir(&path).unwrap();
        let scratch = Self(path);
        fs::create_dir_all(scratch.0.join("src/local/registry")).unwrap();
        fs::create_dir(scratch.0.join("src/local/owners")).unwrap();
        // Compile the actual generator and registry in a dependency-free package
        // with its own target directory so incremental Cargo runs stay isolated.
        for (file, contents) in [
            (
                "Cargo.toml",
                "[package]\nname = \"registry-fixture\"\nversion = \"0.0.0\"\nedition = \"2024\"\n",
            ),
            (
                "Cargo.lock",
                "version = 4\n\n[[package]]\nname = \"registry-fixture\"\nversion = \"0.0.0\"\n",
            ),
            ("build.rs", include_str!("../../../build.rs")),
            ("src/main.rs", "mod local;\nfn main() {}\n"),
            // Stub the journal alongside the other `Control` field types.
            (
                "src/local.rs",
                "mod manifest;\nmod registry;\nmod codec { pub type Value = (); }\n\
                 mod admit { pub(super) struct LocalJobPermit; }\n\
                 mod training_keys { pub(super) struct Browser; }\n\
                 mod journal { pub(super) struct Journal; }\n",
            ),
            ("src/local/registry.rs", include_str!("../registry.rs")),
            // This fixture isolates the generated operation owners.
            ("src/local/registry/controls.rs", ""),
            ("src/local/registry/dispatch.rs", ""),
            ("src/local/registry/tests.rs", ""),
        ] {
            fs::write(scratch.0.join(file), contents).unwrap();
        }
        scratch.require_status_owner(false);
        scratch
    }

    fn require_status_owner(&self, required: bool) {
        fs::write(
            self.0.join("src/local/manifest.rs"),
            format!(
                r#"
pub mod schema {{ pub enum Code {{ Internal }} }}
pub(super) struct Operation {{
    pub name: &'static str,
    pub requires_owner: bool,
}}
pub(super) const OPERATIONS: &[Operation] = &[
    Operation {{ name: "node/status", requires_owner: {required} }},
    Operation {{ name: "chain/head", requires_owner: false }},
];
"#,
            ),
        )
        .unwrap();
    }

    fn cargo(&self) -> Command {
        let mut cargo = Command::new(env!("CARGO"));
        cargo
            .current_dir(&self.0)
            .args(["check", "--locked", "--offline", "--target-dir", "target"])
            .env_remove("CARGO_BUILD_TARGET");
        cargo
    }

    fn check(&self) -> Output {
        self.cargo().output().unwrap()
    }

    fn check_registration(&self) -> String {
        self.check_generated("local_registry.rs")
    }

    fn check_generated(&self, name: &str) -> String {
        let output = self.check();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let mut generated = fs::read_dir(self.0.join("target/debug/build"))
            .unwrap()
            .map(|entry| entry.unwrap().path().join("out").join(name))
            .filter(|file| file.is_file());
        let file = generated
            .next()
            .expect("registration generated into OUT_DIR");
        assert!(generated.next().is_none());
        fs::read_to_string(file).unwrap()
    }

    fn assert_registration_error(&self, message: &str) {
        let output = self.check();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success(), "{stderr}");
        assert!(stderr.contains(message), "{stderr}");
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
