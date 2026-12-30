//! The AgentHub release executable and its embedded runtime payload.
//!
//! The cache tests drive `crates/nacre/src/bundle.rs` directly on the host.
//! `release_artifact_*` checks the built executable named by
//! `NACRE_TEST_APP`; the builder runs it with `--include-ignored`, where an
//! unset variable fails.

#![allow(dead_code)]

#[path = "../src/bundle.rs"]
mod bundle;

use std::{
    fs,
    io::{BufRead, BufReader, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{Arc, Barrier},
    thread,
    time::Duration,
};

use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const NACRE: &str = env!("CARGO_BIN_EXE_nacre");
const PLATFORMS: [&str; 5] = [
    "darwin-arm64",
    "linux-arm64",
    "linux-x64",
    "win32-arm64",
    "win32-x64",
];

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

struct Scratch(PathBuf);

impl Scratch {
    fn new(label: &str) -> Self {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "nacre-bundle-{label}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir(&path).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        }
        Self(path.canonicalize().unwrap())
    }

    fn root(&self) -> PathBuf {
        self.0.join("runtime")
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// The same encoding as packaging/bundle.py `pack`.
fn pack(platform: &str, version: &str, files: &[(&str, &[u8], &str)]) -> Vec<u8> {
    let header = json!({
        "format": 1,
        "platform": platform,
        "version": version,
        "files": files.iter().map(|(path, body, kind)| json!({
            "path": path,
            "size": body.len(),
            "sha256": hex(&Sha256::digest(body)),
            "kind": kind,
        })).collect::<Vec<_>>(),
    });
    let header = serde_json::to_vec(&header).unwrap();
    let mut out = bundle::MAGIC.to_vec();
    out.extend_from_slice(&u32::try_from(header.len()).unwrap().to_le_bytes());
    out.extend_from_slice(&header);
    for (_, body, _) in files {
        out.extend_from_slice(body);
    }
    out
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn host() -> &'static str {
    bundle::platform().expect("a release platform")
}

fn sample(version: &str) -> Vec<u8> {
    let bare = if cfg!(windows) {
        "sidecar/bare.exe"
    } else {
        "sidecar/bare"
    };
    pack(
        host(),
        version,
        &[
            ("SKILL.md", b"# manual\n", "file"),
            (bare, b"runtime image", "image"),
            ("sidecar/main.js", b"export {}\n", "file"),
            (
                "sidecar/node_modules/sodium-native/prebuilds/x/sodium-native.bare",
                b"addon",
                "image",
            ),
            ("sidecar/package.json", br#"{"type":"module"}"#, "file"),
        ],
    )
}

fn lock(payload: &bundle::Payload<'_>) -> String {
    format!(".lock-{}", payload.id)
}

fn entries(root: &Path) -> Vec<String> {
    let mut names: Vec<_> = fs::read_dir(root)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

#[test]
fn size_bound_is_strictly_below_200_mib() {
    for (bytes, accepted) in [
        (0, true),
        (209_715_199, true),
        (209_715_200, false),
        (209_715_201, false),
    ] {
        let observed = bundle::check_size(bytes).is_ok();
        println!("{bytes} bytes: accepted={observed}");
        assert_eq!(observed, accepted);
    }
    assert_eq!(bundle::SIZE_LIMIT, 209_715_200);
}

#[test]
fn platform_key_matches_the_host_and_the_manifest() {
    let key = host();
    let manifest = manifest();
    assert!(
        manifest["runtime"]["assets"].get(key).is_some(),
        "agenthub.json has no asset for the host platform {key}"
    );
}

#[test]
fn payload_parse_accepts_the_packer_encoding() {
    let blob = sample("0.0.1");
    let payload = bundle::Payload::parse(&blob).unwrap();
    assert_eq!(payload.platform, host());
    assert_eq!(payload.files.len(), 5);
    assert!(payload.id.starts_with("0.0.1-"));
    assert_eq!(payload.id.len(), "0.0.1-".len() + 32);
    // The cache name binds the content: one changed byte gives another name.
    let other = pack(host(), "0.0.1", &[("SKILL.md", b"# other\n", "file")]);
    assert_ne!(bundle::Payload::parse(&other).unwrap().id, payload.id);
}

#[test]
fn payload_parse_rejects_malformed_and_aliasing_payloads() {
    let good = sample("0.0.1");
    let mut cases: Vec<(&str, Vec<u8>)> = vec![
        ("empty", Vec::new()),
        ("wrong marker", {
            let mut blob = good.clone();
            blob[0] ^= 1;
            blob
        }),
        ("truncated body", good[..good.len() - 1].to_vec()),
        ("trailing bytes", {
            let mut blob = good.clone();
            blob.push(0);
            blob
        }),
        ("changed body", {
            let mut blob = good.clone();
            let last = blob.len() - 1;
            blob[last] ^= 1;
            blob
        }),
        ("no files", pack(host(), "0.0.1", &[])),
        ("bad version", pack(host(), "v1", &[("a", b"x", "file")])),
        (
            "bad platform",
            pack("windows-arm64", "0.0.1", &[("a", b"x", "file")]),
        ),
    ];
    for path in [
        "../escape",
        "/absolute",
        "a//b",
        "a\\b",
        "a/./b",
        ".hidden",
        "trailing.",
        "CON",
        "nul.txt",
        "com1",
        "LPT9.log",
        "space name",
        "",
    ] {
        cases.push((path, pack(host(), "0.0.1", &[(path, b"x", "file")])));
    }
    cases.push((
        "case alias",
        pack(
            host(),
            "0.0.1",
            &[("Main.js", b"x", "file"), ("main.js", b"y", "file")],
        ),
    ));
    cases.push((
        "file and directory",
        pack(
            host(),
            "0.0.1",
            &[("a", b"x", "file"), ("a/b", b"y", "file")],
        ),
    ));
    cases.push((
        "duplicate",
        pack(host(), "0.0.1", &[("a", b"x", "file"), ("a", b"x", "file")]),
    ));
    cases.push(("unknown kind", {
        let blob = pack(host(), "0.0.1", &[("a", b"x", "file")]);
        String::from_utf8_lossy(&blob)
            .replace("\"file\"", "\"link\"")
            .into_bytes()
    }));
    for (label, blob) in cases {
        let refused = bundle::Payload::parse(&blob).is_err();
        println!("{label:?}: refused={refused}");
        assert!(refused, "accepted {label:?}");
    }
}

#[test]
fn install_extracts_once_then_reuses_the_verified_copy() {
    let scratch = Scratch::new("reuse");
    let blob = sample("0.0.1");
    let payload = bundle::Payload::parse(&blob).unwrap();
    let first = bundle::install(&scratch.root(), &payload).unwrap();
    let main = first.path.join("sidecar/main.js");
    assert_eq!(fs::read(&main).unwrap(), b"export {}\n");
    let identity = fs::metadata(&main).unwrap().modified().unwrap();
    drop(first);
    // Restart: the second start verifies and reuses the same files.
    let second = bundle::install(&scratch.root(), &payload).unwrap();
    assert_eq!(
        fs::metadata(second.path.join("sidecar/main.js"))
            .unwrap()
            .modified()
            .unwrap(),
        identity
    );
    assert_eq!(
        entries(&scratch.root()),
        [lock(&payload), payload.id.clone()]
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&scratch.root()), 0o700);
        assert_eq!(mode(&second.path), 0o700);
        assert_eq!(mode(&second.path.join("sidecar")), 0o700);
        assert_eq!(mode(&second.path.join("sidecar/bare")), 0o700);
        assert_eq!(mode(&second.path.join("sidecar/main.js")), 0o600);
        assert_eq!(mode(&scratch.root().join(lock(&payload))), 0o600);
    }
}

#[cfg(windows)]
#[test]
fn cache_root_uses_the_known_folder_without_localappdata() {
    const CHILD: &str = "NACRE_TEST_CACHE_ROOT_CHILD";
    if std::env::var_os(CHILD).is_some() {
        assert!(std::env::var_os("LOCALAPPDATA").is_none());
        let base = nacre_host::windows::security::local_app_data_dir().unwrap();
        assert_eq!(
            bundle::cache_root().unwrap(),
            base.join("nacre").join("runtime")
        );
        return;
    }
    let status = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "cache_root_uses_the_known_folder_without_localappdata",
        ])
        .env(CHILD, "1")
        .env_remove("LOCALAPPDATA")
        .status()
        .unwrap();
    assert!(status.success());
}

#[test]
fn discovery_lease_releases_after_the_launch_attempt() {
    let scratch = Scratch::new("discovery-lease");
    let root = scratch.root();
    let blob = sample("0.0.1");
    let payload = bundle::Payload::parse(&blob).unwrap();
    let discovered = bundle::SidecarDir::from(bundle::install(&root, &payload).unwrap());
    let script = discovered.path.join("main.js");
    fs::remove_file(&script).unwrap();
    let busy = bundle::install_within(&root, &payload, Duration::ZERO)
        .err()
        .unwrap();
    assert_eq!(busy.kind(), std::io::ErrorKind::ResourceBusy);
    drop(discovered);
    let repaired = bundle::install_within(&root, &payload, Duration::ZERO).unwrap();
    assert_eq!(fs::read(script).unwrap(), b"export {}\n");
    drop(repaired);
}

#[cfg(windows)]
#[test]
fn cache_repairs_an_image_with_identical_bytes_and_no_execute_permission() {
    use nacre_host::windows::files::{Directory, Name};

    let scratch = Scratch::new("image-access");
    let blob = sample("0.0.1");
    let payload = bundle::Payload::parse(&blob).unwrap();
    let copy = bundle::install(&scratch.root(), &payload).unwrap().path;
    let sidecar = copy.join("sidecar");
    let bare = sidecar.join("bare.exe");
    let content = fs::read(&bare).unwrap();
    fs::remove_file(&bare).unwrap();
    {
        let dir = Directory::open_private(&sidecar).unwrap();
        dir.create_file(&Name::text("bare.exe").unwrap())
            .unwrap()
            .io()
            .write_all_at(0, &content)
            .unwrap();
        assert_eq!(fs::read(&bare).unwrap(), content);
        assert!(
            bundle::executable_windows::pin(&dir, &sidecar, &Name::text("bare.exe").unwrap())
                .is_err()
        );
    }
    let _installed = bundle::install_within(&scratch.root(), &payload, Duration::ZERO).unwrap();
    let dir = Directory::open_private(&sidecar).unwrap();
    bundle::executable_windows::pin(&dir, &sidecar, &Name::text("bare.exe").unwrap()).unwrap();
}

#[cfg(windows)]
#[test]
fn cache_repairs_a_script_with_identical_bytes_and_an_image_dacl() {
    use nacre_host::windows::files::{Directory, Name, ReaderShare};

    let scratch = Scratch::new("script-access");
    let blob = sample("0.0.1");
    let payload = bundle::Payload::parse(&blob).unwrap();
    let copy = bundle::install(&scratch.root(), &payload).unwrap().path;
    let sidecar = copy.join("sidecar");
    let script = sidecar.join("main.js");
    let name = Name::text("main.js").unwrap();
    let content = fs::read(&script).unwrap();
    fs::remove_file(&script).unwrap();
    bundle::executable_windows::create_fixture_image(&script)
        .unwrap()
        .write_all(&content)
        .unwrap();
    {
        let dir = Directory::open_private(&sidecar).unwrap();
        assert_eq!(fs::read(&script).unwrap(), content);
        assert!(dir.open_read(&name, ReaderShare::Pinned).is_err());
    }
    let _installed = bundle::install_within(&scratch.root(), &payload, Duration::ZERO).unwrap();
    Directory::open_private(&sidecar)
        .unwrap()
        .open_read(&name, ReaderShare::Pinned)
        .unwrap();
}

#[test]
fn concurrent_installs_publish_one_copy() {
    let scratch = Scratch::new("concurrent");
    let blob = Arc::new(sample("0.0.1"));
    let root = scratch.root();
    let starts = 8;
    let barrier = Arc::new(Barrier::new(starts));
    let workers: Vec<_> = (0..starts)
        .map(|_| {
            let (blob, root, barrier) = (Arc::clone(&blob), root.clone(), Arc::clone(&barrier));
            thread::spawn(move || {
                let payload = bundle::Payload::parse(&blob).unwrap();
                barrier.wait();
                let installed = bundle::install(&root, &payload).unwrap();
                fs::read(installed.path.join("sidecar/package.json")).unwrap()
            })
        })
        .collect();
    for worker in workers {
        assert_eq!(worker.join().unwrap(), br#"{"type":"module"}"#);
    }
    let payload = bundle::Payload::parse(&blob).unwrap();
    println!("{starts} concurrent starts left {:?}", entries(&root));
    assert_eq!(entries(&root), [lock(&payload), payload.id.clone()]);
}

/// Each way a stopped copy can change is detected and repaired.
#[test]
fn changed_cache_is_moved_aside_and_extracted_again() {
    type Change = fn(&Path);
    let changes: [(&str, Change); 5] = [
        ("changed byte", |copy| {
            fs::write(copy.join("sidecar/main.js"), b"export {};\n").unwrap();
        }),
        ("extra file", |copy| {
            fs::write(copy.join("sidecar/extra.js"), b"").unwrap();
        }),
        ("missing file", |copy| {
            fs::remove_file(copy.join("SKILL.md")).unwrap();
        }),
        ("extra directory", |copy| {
            fs::create_dir(copy.join("sidecar/empty")).unwrap();
        }),
        ("truncated file", |copy| {
            fs::write(copy.join("sidecar/package.json"), b"{").unwrap();
        }),
    ];
    for (label, change) in changes {
        let scratch = Scratch::new("changed");
        let blob = sample("0.0.1");
        let payload = bundle::Payload::parse(&blob).unwrap();
        let path = bundle::install(&scratch.root(), &payload).unwrap().path;
        change(&path);
        let repaired = bundle::install(&scratch.root(), &payload).unwrap();
        assert_eq!(
            fs::read(repaired.path.join("sidecar/main.js")).unwrap(),
            b"export {}\n"
        );
        assert!(repaired.path.join("SKILL.md").is_file());
        assert!(!repaired.path.join("sidecar/extra.js").exists());
        assert_eq!(
            entries(&scratch.root()),
            [lock(&payload), payload.id.clone()]
        );
        println!("{label}: repaired");
    }
}

#[cfg(unix)]
#[test]
fn changed_links_and_modes_are_repaired_on_unix() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    type Change = fn(&Path);
    let changes: [(&str, Change); 4] = [
        ("symlink", |copy| {
            let main = copy.join("sidecar/main.js");
            fs::remove_file(&main).unwrap();
            symlink(copy.join("SKILL.md"), &main).unwrap();
        }),
        ("hard link", |copy| {
            fs::hard_link(copy.join("SKILL.md"), copy.join("sidecar/skill-link")).unwrap();
        }),
        ("group readable", |copy| {
            fs::set_permissions(copy.join("SKILL.md"), fs::Permissions::from_mode(0o640)).unwrap();
        }),
        ("executable data", |copy| {
            fs::set_permissions(copy.join("SKILL.md"), fs::Permissions::from_mode(0o700)).unwrap();
        }),
    ];
    for (label, change) in changes {
        let scratch = Scratch::new("links");
        let blob = sample("0.0.1");
        let payload = bundle::Payload::parse(&blob).unwrap();
        let path = bundle::install(&scratch.root(), &payload).unwrap().path;
        change(&path);
        let repaired = bundle::install(&scratch.root(), &payload).unwrap();
        let main = repaired.path.join("sidecar/main.js");
        assert!(fs::symlink_metadata(&main).unwrap().file_type().is_file());
        assert_eq!(
            fs::metadata(repaired.path.join("SKILL.md"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        println!("{label}: repaired");
    }
}

#[test]
fn a_running_copy_is_never_repaired_underneath_it() {
    let scratch = Scratch::new("in-use");
    let blob = sample("0.0.1");
    let payload = bundle::Payload::parse(&blob).unwrap();
    let running = bundle::install(&scratch.root(), &payload).unwrap();
    fs::write(running.path.join("SKILL.md"), b"changed").unwrap();
    let refused = bundle::install_within(&scratch.root(), &payload, Duration::from_millis(300));
    let error = refused.err().expect("repair while in use");
    println!("start while a node holds the changed copy: {error}");
    assert_eq!(error.kind(), std::io::ErrorKind::ResourceBusy);
    assert_eq!(fs::read(running.path.join("SKILL.md")).unwrap(), b"changed");
    drop(running);
    let repaired = bundle::install(&scratch.root(), &payload).unwrap();
    assert_eq!(
        fs::read(repaired.path.join("SKILL.md")).unwrap(),
        b"# manual\n"
    );
}

#[test]
fn interrupted_updates_are_cleaned_before_extraction() {
    let scratch = Scratch::new("interrupted");
    let root = scratch.root();
    let blob = sample("0.0.1");
    let payload = bundle::Payload::parse(&blob).unwrap();
    // A first start creates the private root; then simulate a crash mid-stage
    // and mid-discard, and a copy that was never published.
    drop(bundle::install(&root, &payload).unwrap());
    fs::remove_dir_all(root.join(&payload.id)).unwrap();
    for name in [
        format!(".stage-{}-1-0", payload.id),
        format!(".trash-{}-2-0", payload.id),
    ] {
        fs::create_dir_all(root.join(&name).join("sidecar")).unwrap();
        fs::write(root.join(&name).join("sidecar/main.js"), b"partial").unwrap();
    }
    let installed = bundle::install(&root, &payload).unwrap();
    assert_eq!(
        fs::read(installed.path.join("sidecar/main.js")).unwrap(),
        b"export {}\n"
    );
    assert_eq!(entries(&root), [lock(&payload), payload.id.clone()]);
}

#[test]
fn upgrade_installs_beside_a_running_version_and_removal_reinstalls() {
    let scratch = Scratch::new("upgrade");
    let root = scratch.root();
    let old_blob = sample("0.0.1");
    let new_blob = sample("0.0.2");
    let old = bundle::Payload::parse(&old_blob).unwrap();
    let new = bundle::Payload::parse(&new_blob).unwrap();
    let running = bundle::install(&root, &old).unwrap();
    let upgraded = bundle::install(&root, &new).unwrap();
    assert_ne!(running.path, upgraded.path);
    assert_eq!(
        fs::read(running.path.join("sidecar/main.js")).unwrap(),
        b"export {}\n"
    );
    let mut expected = vec![lock(&old), lock(&new), old.id.clone(), new.id.clone()];
    expected.sort();
    assert_eq!(entries(&root), expected);
    drop((running, upgraded));
    // Removing the cache (or the app and its cache) only costs a fresh extraction.
    fs::remove_dir_all(&root).unwrap();
    let again = bundle::install(&root, &new).unwrap();
    assert!(again.path.join("sidecar/package.json").is_file());
}

#[cfg(unix)]
#[test]
fn a_shared_cache_root_is_refused() {
    use std::os::unix::fs::PermissionsExt;
    let scratch = Scratch::new("shared");
    let root = scratch.root();
    fs::create_dir(&root).unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o755)).unwrap();
    let blob = sample("0.0.1");
    let payload = bundle::Payload::parse(&blob).unwrap();
    let error = bundle::install(&root, &payload).err().expect("shared root");
    assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
    fs::set_permissions(&scratch.0, fs::Permissions::from_mode(0o777)).unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    let error = bundle::install(&root, &payload)
        .err()
        .expect("shared parent");
    assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
    fs::set_permissions(&scratch.0, fs::Permissions::from_mode(0o700)).unwrap();
}

fn manifest() -> Value {
    serde_json::from_slice(&fs::read(repo().join("agenthub.json")).unwrap()).unwrap()
}

fn inventory(binary: &str) -> Value {
    let output = Command::new(binary)
        .args(["interface", "inventory", "--json"])
        .output()
        .unwrap();
    assert!(output.status.success());
    let reply: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(reply["ok"], true);
    reply["data"].clone()
}

fn money_tools(inventory: &Value) -> Vec<String> {
    let mut tools: Vec<String> = inventory["registries"]["mcp"]["operations"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|operation| operation["money_sensitive"] == true)
        .map(|operation| operation["spelling"].as_str().unwrap().to_owned())
        .collect();
    tools.sort();
    tools
}

#[test]
fn manifest_declares_every_target_and_the_spec_commands() {
    let manifest = manifest();
    assert_eq!(manifest["spec"], 1);
    assert_eq!(manifest["id"], "nacre");
    assert_eq!(manifest["toolPrefix"], "nacre");
    assert_eq!(manifest["version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(
        manifest["source"]["tag"],
        format!("v{}", env!("CARGO_PKG_VERSION"))
    );
    // Binary apps on win32-arm64 need AgentHub 0.2.49 or newer.
    assert_eq!(manifest["compatibility"]["agentHub"], ">=0.2.49");
    let runtime = &manifest["runtime"];
    assert_eq!(runtime["type"], "binary");
    assert_eq!(runtime["attestation"], manifest["source"]["repo"]);
    let assets = runtime["assets"].as_object().unwrap();
    let keys: Vec<_> = assets.keys().map(String::as_str).collect();
    assert_eq!(keys, PLATFORMS);
    for (platform, asset) in assets {
        let suffix = if platform.starts_with("win32") {
            ".exe"
        } else {
            ""
        };
        // One single executable per target. The tagged manifest leaves the
        // digest to the detached release manifest.
        assert_eq!(asset, &json!({"file": format!("nacre-{platform}{suffix}")}));
    }
    let argv = |path: &str| manifest.pointer(path).unwrap().clone();
    assert_eq!(
        argv("/run/start"),
        json!({"argv": ["{binary}", "node", "start", "--data", "{data}"], "mode": "foreground"})
    );
    assert_eq!(
        argv("/run/stop/argv"),
        json!(["{binary}", "node", "stop", "--data", "{data}"])
    );
    let status = json!(["{binary}", "node", "status", "--json", "--data", "{data}"]);
    assert_eq!(argv("/run/status/argv"), status);
    assert_eq!(argv("/run/status/running"), "ok");
    assert_eq!(
        argv("/run/stopGuard/argv"),
        json!([
            "{binary}",
            "node",
            "stop-check",
            "--json",
            "--data",
            "{data}"
        ])
    );
    assert_eq!(argv("/run/stopGuard/expect"), "!data.pending");
    assert_eq!(argv("/run/logs"), json!({"captured": true}));
    assert_eq!(
        argv("/mcp"),
        json!({"transport": "stdio", "argv": ["{binary}", "mcp", "--data", "{data}"]})
    );
    assert_eq!(
        argv("/dashboard/ticket"),
        json!([
            "{binary}",
            "dashboard",
            "--ticket",
            "--json",
            "--data",
            "{data}"
        ])
    );
    assert_eq!(argv("/update/whenIdle"), true);
    let network = argv("/permissions/network");
    assert_eq!(
        network,
        json!([
            "p2p",
            "localhost",
            "github.com",
            "release-assets.githubusercontent.com"
        ])
    );
    assert_eq!(argv("/permissions/money"), true);
    let skill = manifest["skill"].as_str().unwrap();
    assert!(repo().join(skill).is_file(), "missing skill {skill}");
    // Spending caps and hub consent need every money-moving tool.
    let declared: Vec<String> = serde_json::from_value(argv("/permissions/moneyTools")).unwrap();
    assert_eq!(declared, money_tools(&inventory(NACRE)));
}

fn test_app() -> PathBuf {
    let app = std::env::var_os("NACRE_TEST_APP")
        .map(PathBuf::from)
        .expect("set NACRE_TEST_APP to the absolute path of the verified release executable");
    assert!(app.is_absolute(), "NACRE_TEST_APP must be absolute");
    app
}

/// Locate the one embedded payload and return exactly its bytes.
fn embedded_payload(bytes: &[u8]) -> &[u8] {
    let marker = bundle::MAGIC.as_slice();
    let starts: Vec<_> = bytes
        .windows(marker.len())
        .enumerate()
        .filter(|(_, window)| *window == marker)
        .map(|(index, _)| index)
        .collect();
    let mut found = Vec::new();
    for start in starts {
        let rest = &bytes[start + marker.len()..];
        let Some(length) = rest.get(..4) else {
            continue;
        };
        let length = u32::from_le_bytes(length.try_into().unwrap()) as usize;
        let Some(header) = rest.get(4..4 + length) else {
            continue;
        };
        let Ok(header) = serde_json::from_slice::<Value>(header) else {
            continue;
        };
        let body: u64 = header["files"]
            .as_array()
            .unwrap()
            .iter()
            .map(|file| file["size"].as_u64().unwrap())
            .sum();
        let end = start + marker.len() + 4 + length + usize::try_from(body).unwrap();
        if let Some(payload) = bytes.get(start..end) {
            found.push(payload);
        }
    }
    assert_eq!(found.len(), 1, "expected exactly one embedded payload");
    found[0]
}

#[test]
#[ignore = "needs NACRE_TEST_APP; the builder runs it with --include-ignored"]
fn release_artifact_embeds_a_complete_payload_below_the_size_limit() {
    let app = test_app();
    let bytes = fs::read(&app).unwrap();
    println!(
        "{}: {} bytes before compression",
        app.display(),
        bytes.len()
    );
    bundle::check_size(bytes.len() as u64).unwrap();
    let payload = bundle::Payload::parse(embedded_payload(&bytes)).unwrap();
    assert_eq!(payload.platform, host());
    let paths: Vec<_> = payload
        .files
        .iter()
        .map(|file| file.path.as_str())
        .collect();
    let bare = if cfg!(windows) {
        "sidecar/bare.exe"
    } else {
        "sidecar/bare"
    };
    for required in [
        bare,
        "sidecar/main.js",
        "sidecar/package.json",
        "SKILL.md",
        "BUILD.json",
        "licenses/LICENSE",
        "licenses/randomx/LICENSE",
        "licenses/randomx/SHA256SUMS",
        "licenses/THIRD_PARTY.json",
    ] {
        assert!(paths.contains(&required), "the payload lacks {required}");
    }
    for file in &payload.files {
        let lower = file.path.to_ascii_lowercase();
        for weights in [".safetensors", ".gguf", ".pt", ".pth", ".ckpt", ".onnx"] {
            assert!(
                !lower.ends_with(weights),
                "weights in payload: {}",
                file.path
            );
        }
        if let Some((_, rest)) = file.path.split_once("/prebuilds/") {
            assert!(
                rest.starts_with(&format!("{}/", host())),
                "foreign addon {}",
                file.path
            );
        }
    }
    let skill = payload.files.iter().find(|f| f.path == "SKILL.md").unwrap();
    assert_eq!(skill.body, fs::read(repo().join("SKILL.md")).unwrap());
    let receipt = payload
        .files
        .iter()
        .find(|f| f.path == "BUILD.json")
        .unwrap();
    let receipt: Value = serde_json::from_slice(receipt.body).unwrap();
    assert_eq!(receipt["platform"], host());
    assert_eq!(receipt["version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(receipt["revision"].as_str().unwrap().len(), 40);
    // The evidence collector reads this line from the --nocapture log.
    println!(
        "revision={} sha256={}",
        receipt["revision"].as_str().unwrap(),
        hex(&Sha256::digest(&bytes))
    );
    assert_eq!(
        receipt["dirty"], false,
        "built from a tree with tracked changes"
    );
    let randomx = fs::read(repo().join("third_party/randomx/SHA256SUMS")).unwrap();
    assert_eq!(
        receipt["randomx_sha256sums_sha256"],
        hex(&Sha256::digest(randomx))
    );
    println!(
        "{} payload files, cache entry {}",
        payload.files.len(),
        payload.id
    );
}

/// Run the release executable with a fresh home and no developer PATH.
fn clean_command(app: &Path, home: &Path) -> Command {
    let mut command = Command::new(app);
    command.env_clear().env("HOME", home);
    #[cfg(windows)]
    for name in [
        "SystemRoot",
        "SystemDrive",
        "USERPROFILE",
        "LOCALAPPDATA",
        "APPDATA",
        "TEMP",
        "TMP",
    ] {
        if let Some(value) = std::env::var_os(name) {
            command.env(name, value);
        }
    }
    command
}

#[test]
#[ignore = "needs NACRE_TEST_APP; the builder runs it with --include-ignored"]
fn release_artifact_runs_without_developer_tools() {
    let app = test_app();
    let home = Scratch::new("clean-home");
    let version = clean_command(&app, &home.0)
        .arg("--version")
        .output()
        .unwrap();
    assert!(version.status.success());
    assert_eq!(
        String::from_utf8(version.stdout).unwrap(),
        format!("nacre {}\n", env!("CARGO_PKG_VERSION"))
    );
    // The released routes and money tools match the manifest.
    let output = clean_command(&app, &home.0)
        .args(["interface", "inventory", "--json"])
        .output()
        .unwrap();
    assert!(output.status.success());
    let reply: Value = serde_json::from_slice(&output.stdout).unwrap();
    let declared: Vec<String> =
        serde_json::from_value(manifest()["permissions"]["moneyTools"].clone()).unwrap();
    assert_eq!(declared, money_tools(&reply["data"]));
    assert_eq!(reply["data"], inventory(NACRE), "the artifact is stale");
    // A detached MCP session initializes and lists tools without a daemon.
    let data = home.0.join("data");
    fs::create_dir(&data).unwrap();
    let mut child = clean_command(&app, &home.0)
        .args(["mcp", "--data"])
        .arg(&data)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());
    let mut send = |line: &str| {
        stdin.write_all(line.as_bytes()).unwrap();
        stdin.write_all(b"\n").unwrap();
        stdin.flush().unwrap();
    };
    send(
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"w25","version":"0"}}}"#,
    );
    let mut line = String::new();
    stdout.read_line(&mut line).unwrap();
    let init: Value = serde_json::from_str(&line).unwrap();
    assert_eq!(init["result"]["serverInfo"]["name"], "nacre");
    send(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#);
    send(r#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}"#);
    line.clear();
    stdout.read_line(&mut line).unwrap();
    let list: Value = serde_json::from_str(&line).unwrap();
    let tools = list["result"]["tools"].as_array().unwrap();
    println!("{} MCP tools", tools.len());
    assert!(tools.len() > declared.len());
    for name in &declared {
        assert!(
            tools.iter().any(|tool| tool["name"] == name.as_str()),
            "MCP lacks {name}"
        );
    }
    drop(send);
    drop(stdin);
    let _ = child.wait();
}
