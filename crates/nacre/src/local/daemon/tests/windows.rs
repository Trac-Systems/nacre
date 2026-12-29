//! Native foreground, packaged runtime, and handoff tests.

use std::{
    fs::{self, File},
    path::PathBuf,
    process::{Child, Command, ExitStatus, Stdio},
    time::Instant,
};

use nacre_codec::{Decode, Encode};
use nacre_host::windows::{
    files::Name,
    pipe::{Address, ApiListener, SidecarListener},
    process::{ProcessIdentity, process_has_exited},
};
use serde_json::{Value as Json, json};

use super::*;
use crate::bundle::executable_windows;
use crate::local::{
    auth::{Client, Invoker},
    fixture_archive as trial_archive,
    fixture_daemon::fixture::{TempTree, copy_node_catalog, copy_tokenizer},
    obligations::Obligations,
    roots::{FileAccess, Root, tests::TestTree},
};

#[path = "../../../../tests/support/cargo.rs"]
mod startup_cargo;
#[path = "../../../../tests/support/mcp.rs"]
mod startup_mcp;
#[path = "../../../../tests/support/process_windows.rs"]
mod startup_process;
#[path = "stop_fixture.rs"]
mod stop;

// The shared in-process harness and the checked-node suites it drives.
#[path = "../../../../tests/support/c24.rs"]
#[allow(
    dead_code,
    reason = "The Windows suites use part of the shared fixture"
)]
mod grant_fixture;
#[path = "harness.rs"]
#[allow(
    dead_code,
    reason = "The Windows suites use part of the shared harness"
)]
mod harness;
pub(in crate::local) use harness::descriptor_budget_fixture;
use harness::{fixture, request};

// The replay audits (verify/block and verify/edit) over the shared fixture.
#[path = "audits.rs"]
mod audits;
#[path = "chain_history.rs"]
mod chain_history;
#[path = "claim_edges.rs"]
pub(in crate::local) mod claim_edges;
#[path = "compute.rs"]
mod compute;
#[path = "diagnostics.rs"]
mod diagnostics;
#[path = "models.rs"]
mod models;
#[path = "openai.rs"]
mod openai;
// The funded wallet fixture of the wallet transaction hosts.
#[path = "payment.rs"]
pub(in crate::local) mod payment;
// The bounty helpers; its foreground test drives the launcher's Unix socket
// test streams.
#[path = "bounty.rs"]
mod bounty;
#[path = "exam_post.rs"]
mod exam_post;
#[path = "release.rs"]
mod release;
#[path = "retention.rs"]
mod retention;
#[path = "upgrades.rs"]
mod upgrades;
// Tests for the checks host, training host and agent jobs.
#[path = "check.rs"]
pub(in crate::local) mod check;
#[path = "serve.rs"]
mod serve;
#[path = "staging.rs"]
mod staging;
#[path = "training.rs"]
mod training;
#[path = "../../../../tests/support/trainhost.rs"]
mod training_input;

use startup_process::terminate_generation;

const STARTUP: Duration = Duration::from_secs(600);
const CLEANUP: Duration = Duration::from_secs(30);

#[test]
fn startup_preflight_reports_a_live_archive_writer_as_busy() {
    use nacre_host::windows::lease::{Lease, Mode};

    let tree = TestTree::new();
    let data = tree.root();
    let chain = data.private_child("chain", true).unwrap();
    let name = Name::text("writer").unwrap();
    let lease = Lease::try_acquire(chain.directory(), &name, Mode::Exclusive)
        .unwrap()
        .unwrap();
    let error = windows::verify_store(&data, "chain").unwrap_err();
    assert_eq!(data_root_io(error).details().1, Code::Busy);
    drop(lease);
    windows::verify_store(&data, "chain").unwrap();

    let other = Name::text("other").unwrap();
    let _lease = Lease::try_acquire(chain.directory(), &other, Mode::Exclusive)
        .unwrap()
        .unwrap();
    let error = windows::verify_store(&data, "chain").unwrap_err();
    assert_eq!(data_root_io(error).details().1, Code::PermissionDenied);
}

#[test]
fn physical_data_path_and_pipe_addresses_are_independent() {
    let tree = TestTree::new();
    let mut path = tree.0.clone();
    let mut root = tree.root();
    for letter in ['a', 'b', 'c'] {
        let name = letter.to_string().repeat(100);
        root = root.private_child(&name, true).unwrap();
        path.push(name);
    }
    assert_eq!(
        Root::open_native(&path).unwrap().directory().identity(),
        root.directory().identity()
    );
    assert!(path.to_str().unwrap().len() > 260);
    let api = ApiListener::bind().unwrap();
    let sidecar = SidecarListener::bind().unwrap();
    let name = sidecar.address().to_string();
    assert_eq!(Address::parse_sidecar(&name).unwrap(), sidecar.address());
    assert!(Address::parse_sidecar(&api.address().to_string()).is_err());
    assert!(Address::parse_sidecar(&name[..name.len() - 1]).is_err());
    assert!(Address::parse_sidecar(&format!("{name}0")).is_err());
    assert_ne!(
        SidecarListener::bind().unwrap().address(),
        sidecar.address()
    );
}

#[test]
fn bare_discovery_refuses_missing_and_invalid_package_before_storage() {
    let tree = TestTree::new();
    let exe = tree.0.join("nacre.exe");
    let missing = windows::PackagedBare::discover(&exe).err().unwrap();
    assert_eq!(missing.details().1, Code::Unavailable);
    let runtime = tree.root().private_child("sidecar", true).unwrap();
    executable_windows::create_fixture_image(&tree.0.join("sidecar/bare.exe"))
        .unwrap()
        .write_all(b"wrong image")
        .unwrap();
    private::stage(&runtime, "main.js", b"// fixture").unwrap();
    let bad = windows::PackagedBare::discover(&exe).err().unwrap();
    assert_eq!(bad.details().1, Code::Unverified);

    // A valid image and script still need the module manifest for main.js.
    let packaged = TestTree::new();
    let packaged_exe = packaged.0.join("nacre.exe");
    let packaged_runtime = packaged.root().private_child("sidecar", true).unwrap();
    executable_windows::create_fixture_image(&packaged.0.join("sidecar/bare.exe"))
        .unwrap()
        .write_all(&fixture_image_header())
        .unwrap();
    private::stage(&packaged_runtime, "main.js", b"// fixture").unwrap();
    let missing = windows::PackagedBare::discover(&packaged_exe)
        .err()
        .unwrap();
    assert_eq!(missing.details().1, Code::Unavailable);
    private::stage(&packaged_runtime, "package.json", br#"{"type":"commonjs"}"#).unwrap();
    let commonjs = windows::PackagedBare::discover(&packaged_exe)
        .err()
        .unwrap();
    assert_eq!(commonjs.details().1, Code::Unverified);
    private::replace(
        &packaged_runtime,
        "package.json",
        br#"{"name":"@nacre/sidecar","type":"module","main":"main.js"}"#,
    )
    .unwrap();
    windows::PackagedBare::discover(&packaged_exe)
        .unwrap()
        .revalidate()
        .unwrap();
    for root in [&tree.0, &packaged.0] {
        for name in [
            "chain",
            "exam",
            "model",
            "grants",
            "launch-jobs",
            "api.rendezvous",
        ] {
            assert!(!root.join(name).exists(), "{name}");
        }
    }
}

/// Bare loads each native addon of the installed runtime as a DLL image, and
/// Windows maps an image only through a handle with FILE_EXECUTE. A file that
/// an installer copies into the private runtime tree inherits that right for
/// the owner alone. nacre's own explicit private files stay non-executable.
#[test]
#[allow(unsafe_code)]
fn private_runtime_addon_loads_for_the_owner_and_admits_no_other_account() {
    use std::{
        ffi::{OsString, c_void},
        os::windows::ffi::{OsStrExt, OsStringExt},
        ptr::null_mut,
    };

    use nacre_host::windows::files::ReaderShare;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetSystemDirectoryW(path: *mut u16, length: u32) -> u32;
        fn LoadLibraryExW(path: *const u16, file: *mut c_void, flags: u32) -> *mut c_void;
        fn FreeLibrary(module: *mut c_void) -> i32;
    }
    // Bare loads addons through libuv's uv_dlopen, which passes this flag.
    const LOAD_WITH_ALTERED_SEARCH_PATH: u32 = 0x0008;
    const ERROR_ACCESS_DENIED: i32 = 5;

    let mut system = [0_u16; 260];
    // SAFETY: The buffer is writable for the stated number of UTF-16 units.
    let length = unsafe { GetSystemDirectoryW(system.as_mut_ptr(), system.len() as u32) };
    let length = usize::try_from(length).unwrap();
    assert!(length > 0 && length < system.len(), "system directory");
    // A small system DLL stands in for udx-native.bare and the other addons.
    let source = PathBuf::from(OsString::from_wide(&system[..length])).join("version.dll");

    let tree = TestTree::new();
    let prebuilds = ["sidecar", "node_modules", "addon", "prebuilds", "win32"]
        .into_iter()
        .try_fold(tree.root(), |dir, name| dir.private_child(name, true))
        .unwrap();
    let addon = Name::text("addon.bare").unwrap();
    copy_into(&prebuilds, &addon, &source).unwrap();
    let data = Name::text("data.bare").unwrap();
    let mut file = prebuilds
        .open_named_file(&data, FileAccess::Create)
        .unwrap();
    io::copy(&mut File::open(&source).unwrap(), &mut file).unwrap();
    drop(file);

    let load = |name: &Name| {
        prebuilds.directory().with_drive_path(|dir| {
            let path: Vec<u16> = dir
                .join(name.to_os_string())
                .as_os_str()
                .encode_wide()
                .chain([0])
                .collect();
            // SAFETY: The path is NUL-terminated and outlives the call.
            let module =
                unsafe { LoadLibraryExW(path.as_ptr(), null_mut(), LOAD_WITH_ALTERED_SEARCH_PATH) };
            if module.is_null() {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: This test loaded the module above and holds no pointer
            // into it. Unloading unmaps the file before the tree is removed.
            if unsafe { FreeLibrary(module) } == 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        })
    };
    load(&addon).unwrap();
    let refused = load(&data).unwrap_err();
    assert_eq!(
        refused.raw_os_error(),
        Some(ERROR_ACCESS_DENIED),
        "{refused}"
    );
    println!("installed addon: loaded; explicit private file: {refused}");

    // The private reader refuses any entry for another account, and any
    // deny entry, so no other account can write or replace either file.
    for name in [&addon, &data] {
        prebuilds
            .directory()
            .open_read(name, ReaderShare::Pinned)
            .unwrap();
    }
}

/// The DOS and PE headers that discovery checks for this machine.
fn fixture_image_header() -> [u8; 90] {
    let machine: u16 = if cfg!(target_arch = "aarch64") {
        0xaa64
    } else {
        0x8664
    };
    let mut image = [0; 90];
    image[..2].copy_from_slice(b"MZ");
    image[60..64].copy_from_slice(&64_u32.to_le_bytes());
    image[64..68].copy_from_slice(b"PE\0\0");
    image[68..70].copy_from_slice(&machine.to_le_bytes());
    // Optional header size, executable characteristics and the PE32+ magic.
    image[84..86].copy_from_slice(&240_u16.to_le_bytes());
    image[86..88].copy_from_slice(&0x0022_u16.to_le_bytes());
    image[88..90].copy_from_slice(&0x020b_u16.to_le_bytes());
    image
}

struct ChildGuard(Child);

impl ChildGuard {
    fn wait(&mut self, timeout: Duration) -> ExitStatus {
        poll(timeout, "child exit", || self.0.try_wait().unwrap())
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if self.0.try_wait().ok().flatten().is_none() {
            let _ = self.0.kill();
            let deadline = Instant::now() + CLEANUP;
            while Instant::now() < deadline {
                if self.0.try_wait().ok().flatten().is_some() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
        }
    }
}

fn poll<T>(timeout: Duration, context: &str, mut attempt: impl FnMut() -> Option<T>) -> T {
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(result) = attempt() {
            return result;
        }
        assert!(Instant::now() < deadline, "timed out waiting for {context}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn wait_exit(generation: ProcessIdentity) {
    poll(CLEANUP, &format!("PID {} to exit", generation.pid), || {
        process_has_exited(generation).unwrap().then_some(())
    });
}

fn generation(value: &Json) -> ProcessIdentity {
    ProcessIdentity {
        pid: value["pid"].as_u64().unwrap().try_into().unwrap(),
        created: value["created"].as_u64().unwrap(),
    }
}

fn read_json(path: &Path) -> Option<Json> {
    let bytes = fs::read(path).ok()?;
    serde_json::from_slice(&bytes).ok()
}

/// Copy one packaged file as an installer does. An ordinary create inherits
/// the private directory's owner-only file entry, which lets the owner map
/// Bare's `.bare` and `.node` addons. Discovery pins the executables, so they
/// get their own protected owner-only image DACL.
pub(in crate::local) fn copy_into(dir: &Root, name: &Name, source: &Path) -> io::Result<()> {
    let mut from = File::open(source)?;
    let filename = name.to_os_string();
    let executable = Path::new(&filename)
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("exe"));
    let mut to = dir.directory().with_native_path(|path| {
        let path = path.join(filename);
        if executable {
            executable_windows::create_fixture_image(&path)
        } else {
            File::create_new(path)
        }
    })?;
    io::copy(&mut from, &mut to)?;
    Ok(())
}

pub(in crate::local) fn install_files(dir: &Root, from: &Path) -> io::Result<()> {
    use std::os::windows::fs::MetadataExt;

    for entry in from.read_dir()? {
        let entry = entry?;
        let source = entry.path();
        let metadata = source.symlink_metadata()?;
        if metadata.file_attributes() & 0x400 != 0 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let name = entry.file_name();
        if metadata.is_dir() {
            install_files(
                &dir.private_child(name.to_str().ok_or(io::ErrorKind::InvalidData)?, true)?,
                &source,
            )?;
        } else {
            copy_into(dir, &Name::native(&name)?, &source)?;
        }
    }
    Ok(())
}

fn fixture_definition(data: &Root) -> nacre_rules::Genesis {
    let repo = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let fixture = nacre_replay::fixture_genesis_objects(repo).unwrap();
    let genesis =
        nacre_rules::Genesis::decode_exact(fixture.get("Genesis", &fixture.tip()).unwrap().wire())
            .unwrap();
    let table = nacre_rules::ParameterTable::private_tiny();
    assert_eq!(genesis.parameters, table.hash());
    private::stage(data, "genesis.nbe", &genesis.encode_to_vec()).unwrap();
    private::stage(data, "parameters.nbe", &table.encode_to_vec()).unwrap();
    let objects = data.private_child("objects", true).unwrap();
    for object in fixture.records().filter(|object| {
        matches!(
            object.kind(),
            "Pool" | "Suites" | "Blob" | "Source" | "Document" | "Problem" | "Shard"
        )
    }) {
        let name = blake3::Hash::from_bytes(object.id()).to_hex();
        let mut file = objects
            .open_named_file(&Name::text(name.as_str()).unwrap(), FileAccess::Create)
            .unwrap();
        file.write_all(object.wire()).unwrap();
    }
    genesis
}

struct Fixture {
    data: Root,
    config: Root,
    path: PathBuf,
    account: PathBuf,
    tree: TestTree,
}

impl Fixture {
    fn new(bootstrap: &str, tokenizer: bool) -> Self {
        let tree = TestTree::new();
        let root = tree.root();
        root.private_child("data dir Δ", true).unwrap();
        let path = tree.0.join("data dir Δ");
        let account = tree.0.join("account");
        let data = Root::approve_data(path.to_str().unwrap()).unwrap();
        let config = root
            .private_child("account", true)
            .unwrap()
            .private_child(".nacre", true)
            .unwrap();
        let genesis = fixture_definition(&data);
        private::stage(
            &config,
            "approvals.json",
            json!({"version":1,"data":path}).to_string().as_bytes(),
        )
        .unwrap();
        let net = genesis.network.id();
        private::stage(
            &config,
            "grants.json",
            json!({"version":1,"grants":[
                {"client":"cli","principal":"operator","network":net,"fork":0,
                 "operations":["node/status","node/stop"]},
                {"client":"mcp","principal":"assistant","network":net,"fork":0,
                 "operations":["jobs/status","node/status"]},
                {"client":"dashboard","principal":"browser","network":net,"fork":0,
                 "operations":["node/status"]}
            ]})
            .to_string()
            .as_bytes(),
        )
        .unwrap();
        private::stage(
            &config,
            "mcp-launch.json",
            json!({"version":1,"principal":"assistant","data":path})
                .to_string()
                .as_bytes(),
        )
        .unwrap();
        private::stage(&data, "test-launch-bootstrap", bootstrap.as_bytes()).unwrap();
        if tokenizer {
            let from = PathBuf::from(std::env::var_os("NACRE_TEXT_TOKENIZER_DIR").unwrap());
            let to = data.private_child("tokenizer", true).unwrap();
            for art in nacre_text::ARTIFACTS {
                copy_into(&to, &Name::text(art.name).unwrap(), &from.join(art.name)).unwrap();
            }
        }
        Self {
            data,
            config,
            path,
            account,
            tree,
        }
    }

    fn command(&self, exe: &Path) -> Command {
        let mut command = Command::new(exe);
        // An archive start inspects in a scratch directory under the
        // temporary directory. Without TEMP and TMP, Windows falls back to
        // the Windows directory itself.
        command
            .env_clear()
            .env("NACRE_NT1_TEST_ACCOUNT_HOME", &self.account)
            .env("TEMP", &self.tree.0)
            .env("TMP", &self.tree.0);
        if let Some(root) = std::env::var_os("SystemRoot") {
            command.env("SystemRoot", root);
        }
        command
            .current_dir(&self.tree.0)
            .arg("--data")
            .arg(&self.path);
        command
    }

    fn approval(&self, operation: &str, body: &str) -> String {
        use crate::local::auth::{Client, decision, unix_ms};

        let launcher = Launcher::from_config(&self.config, &self.path).unwrap();
        let review = if operation == crate::local::launch_job::START_OPERATION {
            let fields = crate::local::mcp::prepare_start(body.as_bytes(), |_| None).unwrap();
            crate::local::launch_job::review(&launcher, &fields).unwrap()
        } else {
            let codec = OperationCodec::new(operation).unwrap();
            runtime()
                .unwrap()
                .block_on(launcher.review(&codec, body.as_bytes(), Client::Mcp))
                .unwrap()
        };
        decision::issue(
            &self.config,
            review.binding().unwrap(),
            decision::expires(unix_ms().unwrap()).unwrap(),
            unix_ms,
        )
        .unwrap()
    }

    fn cli(&self, exe: &Path, args: &[&str]) -> (ExitStatus, Json) {
        let path = self.tree.0.join("reply");
        let mut process = ChildGuard(
            self.command(exe)
                .arg("--json")
                .args(args)
                .stdout(File::create(&path).unwrap())
                .spawn()
                .unwrap(),
        );
        let exit = process.wait(CLEANUP);
        let reply = read_json(&path).unwrap_or_else(|| panic!("CLI reply for {args:?}: {exit}"));
        (exit, reply)
    }

    fn start(&self, exe: &Path, kind: &str, check: &str, home_router: bool) -> (ChildGuard, Json) {
        let path = self.tree.0.join("startup");
        let stderr = self.tree.0.join("startup-stderr");
        let mut process = ChildGuard(
            self.command(exe)
                .args(["--json", "node", "start", "--kind", kind, "--check", check])
                .arg(if home_router {
                    "--home-router"
                } else {
                    "--home-router=false"
                })
                .stdout(File::create(&path).unwrap())
                .stderr(File::create(&stderr).unwrap())
                .spawn()
                .unwrap(),
        );
        let reply = poll(STARTUP, "foreground status", || {
            let result = read_json(&path);
            if result.is_none() {
                assert!(
                    process.0.try_wait().unwrap().is_none(),
                    "foreground exited before status"
                );
            }
            result
        });
        assert_eq!(
            reply["ok"],
            true,
            "{reply}\n{kind}/{check}, CLI stderr:\n{}",
            fs::read_to_string(&stderr).unwrap_or_default()
        );
        let mode = if home_router { "on" } else { "off" };
        let expected = format!("Home router mode: {mode}");
        assert!(
            fs::read_to_string(stderr)
                .unwrap()
                .lines()
                .any(|line| line == expected)
        );
        let port = private::read(&self.data, "api.port", 5)
            .expect("ready Windows test CLI publishes a private TCP port");
        let port = std::str::from_utf8(&port).unwrap().parse::<u16>().unwrap();
        assert_ne!(port, 0);
        (process, reply)
    }

    fn assert_transport(&self, mode: &str) {
        let path = self.path.join("sidecar/startup.log");
        assert_eq!(
            fs::read_to_string(path).unwrap().trim(),
            format!("Home router mode: {mode}")
        );
    }

    fn sidecar(&self) -> ProcessIdentity {
        let root = self.data.sidecar().unwrap().open_dir("seen").unwrap();
        let bytes = private::read(&root, ".writer-generation", 60).unwrap();
        assert_eq!(bytes.len(), 60);
        ProcessIdentity {
            pid: u32::from_le_bytes(bytes[16..20].try_into().unwrap()),
            created: u64::from_le_bytes(bytes[20..28].try_into().unwrap()),
        }
    }

    fn stop(&self, exe: &Path) {
        let (exit, reply) = self.cli(exe, &["node", "stop"]);
        assert!(exit.success(), "{reply}");
        assert_eq!(reply["data"]["accepted"], true, "{reply}");
    }

    fn stop_with_accepted_request(&self, exe: &Path, child: &mut ChildGuard) {
        use crate::local::connection;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let (bundle, ..) = local_definition(&self.data).unwrap();
            let bootstrap = Auth::read_bootstrap_for_request(&self.data).unwrap();
            let request = json!({
                "principal":"operator", "client":"cli",
                "network":bundle.genesis.network.id(), "fork":0,
                "operations":["node/status","node/stop"], "seconds":60
            }).to_string();
            let attach = connection::exchange(
                connection::connect(&self.data).await.unwrap(),
                "/v1/auth/attach",
                &bootstrap,
                request.as_bytes(),
            ).await.unwrap();
            let attach: Json = serde_json::from_slice(&attach.body).unwrap();
            let bearer = attach["data"]["handle"].as_str().unwrap();

            let mut held = connection::connect(&self.data).await.unwrap();
            held.write_all(b"P").await.unwrap();
            // A second request can finish only after the listener hands the
            // first pipe instance to its connection task.
            let (exit, status) = self.cli(exe, &["node", "status"]);
            assert!(exit.success(), "{status}");
            self.stop(exe);
            assert!(child.0.try_wait().unwrap().is_none());
            let head = format!(
                "OST /v1/node/status HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {bearer}\r\nContent-Type: application/json\r\nAccept: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
            );
            let mut response = Vec::new();
            tokio::time::timeout(Duration::from_secs(5), async {
                held.write_all(head.as_bytes()).await?;
                held.read_to_end(&mut response).await?;
                io::Result::Ok(())
            }).await.unwrap().unwrap();
            let body_start = response.windows(4).position(|bytes| bytes == b"\r\n\r\n")
                .expect("drained HTTP reply") + 4;
            let reply: Json = serde_json::from_slice(&response[body_start..]).unwrap();
            assert_eq!(reply["error"]["code"], "busy", "{reply}");
        });
    }

    fn assert_read(&self, exe: &Path, expected: &Json) {
        let (exit, reply) = self.cli(exe, &["node", "status"]);
        assert!(exit.success(), "{reply}");
        for key in ["kind", "check", "head"] {
            assert_eq!(reply["data"][key], expected["data"][key], "{reply}");
        }
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let Ok(entries) = self.path.join("launch-jobs").read_dir() else {
            return;
        };
        for path in entries.flatten().map(|entry| entry.path()) {
            if path.extension().is_none_or(|extension| extension != "json") {
                continue;
            }
            if let Some(record) = read_json(&path) {
                for role in ["observer", "worker"] {
                    let value = &record["native"][role];
                    let (Some(pid), Some(created)) = (
                        value["pid"]
                            .as_u64()
                            .and_then(|pid| u32::try_from(pid).ok()),
                        value["created"].as_u64(),
                    ) else {
                        continue;
                    };
                    let generation = ProcessIdentity { pid, created };
                    if let Err(error) = terminate_generation(generation, 1) {
                        eprintln!("cleanup of fixture PID {pid}: {error}");
                    }
                }
            }
        }
    }
}

#[test]
#[ignore = "requires the staged ARM64 Bare runtime, tokenizer, and joined Windows CLI"]
fn cli_and_authorized_mcp_report_transport_startup() {
    let install = TestTree::new();
    let installed = install.root();
    let source = PathBuf::from(
        std::env::var_os("NACRE_TEST_SIDECAR_PACKAGE")
            .expect("set NACRE_TEST_SIDECAR_PACKAGE to the verified package fixture"),
    );
    // Without the manifest's "type": "module", Bare loads test/testnet.js and
    // main.js as CommonJS and exits on their first import statement.
    assert!(
        source.join("package.json").is_file(),
        "copy sidecar/package.json into the NACRE_TEST_SIDECAR_PACKAGE fixture {}",
        source.display()
    );
    let cli = install.0.join("nacre.exe");
    let fallback;
    let target = match std::env::var_os("CARGO_TARGET_DIR") {
        Some(path) => PathBuf::from(path).join("cli"),
        None => {
            fallback = crate::local::fixture_daemon::fixture::TempTree::build_tree().unwrap();
            fallback.0.clone()
        }
    };
    copy_into(
        &installed,
        &Name::text("nacre.exe").unwrap(),
        &startup_cargo::build_cli(&target),
    )
    .unwrap();
    let runtime = installed.private_child("sidecar", true).unwrap();
    install_files(&runtime, &source).unwrap();

    let bootstrap_path = install.0.join("bootstrap");
    let _testnet = ChildGuard(
        Command::new(install.0.join("sidecar/bare.exe"))
            .arg(install.0.join("sidecar/test/testnet.js"))
            .stdin(Stdio::piped())
            .stdout(File::create(&bootstrap_path).unwrap())
            .spawn()
            .unwrap(),
    );
    let bootstrap = poll(CLEANUP, "loopback Bare testnet", || {
        let text = fs::read_to_string(&bootstrap_path).ok()?;
        text.ends_with('\n').then(|| text.trim().to_owned())
    });
    assert!(bootstrap.split(',').all(|entry| {
        entry
            .parse::<std::net::SocketAddrV4>()
            .is_ok_and(|addr| addr.ip().is_loopback())
    }));

    let refused = Fixture::new(&bootstrap, false);
    let empty = installed.private_child("empty", true).unwrap();
    let no_bundle = install.0.join("empty/nacre.exe");
    copy_into(&empty, &Name::text("nacre.exe").unwrap(), &cli).unwrap();
    let (_, reply) = refused.cli(&no_bundle, &["node", "start"]);
    assert_eq!(reply["error"]["code"], "unavailable", "{reply}");
    let (_, reply) = refused.cli(&cli, &["node", "start"]);
    assert_eq!(reply["error"]["code"], "missing-data", "{reply}");
    for name in [
        "chain",
        "model",
        "exam",
        "grants",
        "sidecar",
        "api.rendezvous",
        "launch-jobs",
    ] {
        assert!(!refused.path.join(name).exists(), "{name}");
    }
    let mismatch_path = refused.tree.0.join("mismatch");
    let mut mismatch = ChildGuard(
        Command::new(&cli)
            .env("NACRE_NT1_TEST_ACCOUNT_HOME", &refused.account)
            .args(["--json", "--data"])
            .arg(&install.0)
            .args(["node", "start"])
            .stdout(File::create(&mismatch_path).unwrap())
            .spawn()
            .unwrap(),
    );
    assert!(!mismatch.wait(CLEANUP).success());
    let reply = read_json(&mismatch_path).unwrap();
    assert_eq!(reply["error"]["code"], "permission-denied", "{reply}");

    private::replace(
        &refused.config,
        "mcp-launch.json",
        json!({"version":1,"principal":"other","data":refused.path})
            .to_string()
            .as_bytes(),
    )
    .unwrap();
    let mut session = startup_mcp::Session::open(refused.command(&cli), "test-launch-denied");
    let reply = session.call("nacre_node_start", "{}");
    assert_eq!(
        reply["structuredContent"]["error"]["code"], "permission-denied",
        "{reply}"
    );
    session.close();
    assert!(!refused.path.join("launch-jobs").exists());

    for (kind, check, home_router) in [
        ("full", "sample", false),
        ("full", "all", true),
        ("serving", "sample", true),
        ("serving", "all", false),
        ("archive", "sample", true),
        ("archive", "all", false),
    ] {
        let fixture = Fixture::new(&bootstrap, true);
        let (mut child, reply) = fixture.start(&cli, kind, check, home_router);
        assert_eq!(reply["data"]["kind"], kind);
        assert_eq!(reply["data"]["check"], check);
        if check == "all" {
            assert_eq!(reply["data"]["skipped"], json!([]));
        }
        fixture.assert_transport(if home_router { "on" } else { "off" });
        fixture.assert_read(&cli, &reply);
        let sidecar = fixture.sidecar();
        assert!(!process_has_exited(sidecar).unwrap());
        if kind == "full" && check == "sample" {
            let (exit, ticket) = fixture.cli(&cli, &["dashboard", "--ticket"]);
            assert!(exit.success());
            assert!(
                ticket["url"]
                    .as_str()
                    .is_some_and(|url| url.starts_with("http://127.0.0.1:"))
            );
            assert!((1..=60).contains(&ticket["expiresIn"].as_u64().unwrap()));
            assert!(ticket.get("data").is_none());
            fixture.stop_with_accepted_request(&cli, &mut child);
        } else {
            fixture.stop(&cli);
        }
        assert!(child.wait(CLEANUP).success());
        wait_exit(sidecar);
        let different_mode = if check == "all" { "sample" } else { "all" };
        let (_, reply) = fixture.cli(
            &cli,
            &["node", "start", "--kind", kind, "--check", different_mode],
        );
        assert_eq!(reply["error"]["code"], "unverified", "{reply}");
    }

    busy_stop_and_restart(&cli, &bootstrap);
    mcp_handoff_and_recovery(&cli, &bootstrap);
    interrupted_handoffs(&cli, &bootstrap);
}

fn busy_stop_and_restart(cli: &Path, bootstrap: &str) {
    let fixture = Fixture::new(bootstrap, true);
    private::stage(&fixture.data, "test-launch-pending", b"1").unwrap();
    let (mut child, reply) = fixture.start(cli, "full", "sample", false);
    let sidecar = fixture.sidecar();
    let (exit, refused) = fixture.cli(cli, &["node", "stop"]);
    assert!(!exit.success());
    assert_eq!(refused["error"]["code"], "busy", "{refused}");
    fixture.assert_read(cli, &reply);

    child.0.kill().unwrap();
    child.wait(CLEANUP);
    wait_exit(sidecar);
    let cut = Name::text("test-launch-pending").unwrap();
    let directory = fixture.data.directory();
    let evidence = directory.probe(&cut).unwrap().unwrap();
    directory.remove_matching_entry(&cut, evidence).unwrap();
    {
        let mut obligations = Obligations::open(&fixture.data).unwrap();
        assert!(obligations.has_pending());
        obligations.discard_unsent("operator", [21; 32]).unwrap();
        obligations.flush().unwrap();
    }
    let (mut reopened, reply) = fixture.start(cli, "full", "sample", false);
    assert_eq!(reply["data"]["kind"], "full");
    fixture.stop(cli);
    assert!(reopened.wait(CLEANUP).success());
}

fn saved_record(fixture: &Fixture, id: &str) -> PathBuf {
    fixture.path.join("launch-jobs").join(format!("{id}.json"))
}

fn mcp_handoff_and_recovery(cli: &Path, bootstrap: &str) {
    let fixture = Fixture::new(bootstrap, true);
    let mut ids = Vec::new();
    for failure in [None, Some("worker"), Some("observer")] {
        let mut session = startup_mcp::Session::open(fixture.command(cli), "test-launch-transport");
        let body = r#"{"home_router":true}"#;
        let approval = fixture.approval("node/start", body);
        let job = session.call_decided("nacre_node_start", body, &approval);
        let job = &job["structuredContent"];
        assert_eq!(job["ok"], true, "{job}");
        let id = job["data"]["job_id"].as_str().unwrap();
        ids.push(id.to_owned());
        let record = saved_record(&fixture, id);
        let intent = read_json(&record).unwrap();
        assert_eq!(intent["native"]["released"], true);
        let observer = generation(&intent["native"]["observer"]);
        let worker = generation(&intent["native"]["worker"]);
        session.close();

        let startup = poll(STARTUP, "handed-off foreground status", || {
            read_json(&record.with_extension("status"))
        });
        assert!(!process_has_exited(observer).unwrap());
        assert!(!process_has_exited(worker).unwrap());
        fixture.assert_transport("on");
        fixture.assert_read(cli, &startup);
        {
            let mut session =
                startup_mcp::Session::open(fixture.command(cli), "test-launch-job-status");
            let body = json!({"job_id":id}).to_string();
            let approval = fixture.approval("jobs/status", &body);
            let progress = session.call_decided("nacre_jobs_status", &body, &approval);
            assert_eq!(
                progress["structuredContent"]["data"]["state"], "running",
                "{progress}"
            );
            session.close();
        }
        let sidecar = fixture.sidecar();
        match failure {
            None => fixture.stop(cli),
            Some("worker") => terminate_generation(worker, 0xc000_013a).unwrap(),
            Some("observer") => terminate_generation(observer, 0xc000_013a).unwrap(),
            _ => unreachable!(),
        }
        wait_exit(worker);
        wait_exit(sidecar);
        wait_exit(observer);

        if failure == Some("observer") {
            // The next authenticated MCP session settles a generation whose
            // observer died before publishing the operating system exit.
            let mut session =
                startup_mcp::Session::open(fixture.command(cli), "test-launch-recovery");
            let reply = session.call("nacre_node_status", "{}");
            assert_eq!(reply["structuredContent"]["ok"], false, "{reply}");
            session.close();
        }
        let exit = poll(CLEANUP, "durable launch exit", || {
            let saved = read_json(&record)?;
            saved["exit"].is_object().then_some(saved)
        });
        match failure {
            None => assert_eq!(exit["exit"], json!({"code":0,"signal":null})),
            Some("worker") => {
                assert_eq!(exit["exit"], json!({"code":-1073741510i32,"signal":null}))
            }
            Some("observer") => {
                assert_eq!(exit["exit"], json!({"code":null,"signal":null}));
                assert_eq!(exit["observation_lost"], true);
            }
            _ => unreachable!(),
        }
    }

    // Reopen the approved archive after the abrupt observer and worker cuts.
    let (mut reopened, _) = fixture.start(cli, "full", "sample", false);
    let mut session = startup_mcp::Session::open(fixture.command(cli), "test-launch-retained-jobs");
    for (id, state) in ids.iter().zip(["complete", "failed", "failed"]) {
        let body = json!({"job_id":id}).to_string();
        let approval = fixture.approval("jobs/status", &body);
        let progress = session.call_decided("nacre_jobs_status", &body, &approval);
        assert_eq!(
            progress["structuredContent"]["data"]["state"], state,
            "{progress}"
        );
    }
    session.close();
    fixture.stop(cli);
    assert!(reopened.wait(CLEANUP).success());
}

struct PendingMcp {
    child: ChildGuard,
    stdout: PathBuf,
}

impl PendingMcp {
    fn start(fixture: &Fixture, cli: &Path) -> Self {
        let stdout = fixture.tree.0.join("mcp-output");
        let mut child = ChildGuard(
            fixture
                .command(cli)
                .arg("mcp")
                .stdin(Stdio::piped())
                .stdout(File::create(&stdout).unwrap())
                .spawn()
                .unwrap(),
        );
        let input = child.0.stdin.as_mut().unwrap();
        writeln!(
            input,
            "{}",
            json!({
                "jsonrpc":"2.0", "id":1, "method":"initialize",
                "params":{"protocolVersion":"2025-06-18","capabilities":{},
                          "clientInfo":{"name":"test-launch-cut","version":"1"}}
            })
        )
        .unwrap();
        let initialized = Self { child, stdout };
        assert_eq!(initialized.reply(1, CLEANUP)["serverInfo"]["name"], "nacre");
        initialized
    }

    fn call_start(&mut self, decision: &str) {
        let input = self.child.0.stdin.as_mut().unwrap();
        writeln!(
            input,
            "{}",
            json!({"jsonrpc":"2.0","method":"notifications/initialized"})
        )
        .unwrap();
        writeln!(
            input,
            "{}",
            json!({
                "jsonrpc":"2.0","id":2,"method":"tools/call",
                "params":{"name":"nacre_node_start","arguments":{},"_meta":{"nacre/decision":decision}}
            })
        )
        .unwrap();
    }

    fn reply(&self, id: u64, timeout: Duration) -> Json {
        poll(timeout, "MCP reply", || {
            fs::read_to_string(&self.stdout)
                .ok()?
                .lines()
                .filter_map(|line| serde_json::from_str::<Json>(line).ok())
                .find(|reply| reply["id"] == id)
                .map(|reply| reply["result"].clone())
        })
    }
}

fn one_intent(fixture: &Fixture) -> (PathBuf, Json) {
    poll(CLEANUP, "launch intent", || {
        fixture
            .path
            .join("launch-jobs")
            .read_dir()
            .ok()?
            .filter_map(Result::ok)
            .map(|entry| entry.path())
            .filter(|path| path.extension().is_some_and(|ext| ext == "json"))
            .find_map(|path| read_json(&path).map(|record| (path, record)))
    })
}

fn pause(fixture: &Fixture, point: &str) -> ProcessIdentity {
    let path = fixture.path.join(format!("test-launch-paused-{point}"));
    let actor = poll(STARTUP, point, || read_json(&path));
    generation(&actor)
}

fn interrupted_handoffs(cli: &Path, bootstrap: &str) {
    for point in [
        "mcp-before-gate",
        "mcp-after-gate",
        "mcp-before-release",
        "mcp-after-release",
        "observer-before-ready",
        "observer-after-ready",
        "observer-before-worker-gate",
        "observer-after-worker-gate",
        "worker-before-ready",
        "worker-after-ready",
    ] {
        let fixture = Fixture::new(bootstrap, true);
        let selected = if point == "observer-after-ready" {
            format!("{point},mcp-before-release")
        } else {
            point.into()
        };
        private::stage(&fixture.data, "test-launch-cut", selected.as_bytes()).unwrap();
        let mut mcp = PendingMcp::start(&fixture, cli);
        mcp.call_start(&fixture.approval("node/start", "{}"));
        let process = pause(&fixture, point);
        if point == "observer-after-ready" {
            pause(&fixture, "mcp-before-release");
        }
        let (path, intent) = one_intent(&fixture);
        let native = &intent["native"];
        let observer = generation(&native["observer"]);
        let worker = native["worker"]
            .is_object()
            .then(|| generation(&native["worker"]));
        let released = native["released"] == true;
        let sidecar = point.starts_with("worker-").then(|| fixture.sidecar());

        terminate_generation(process, 0xc000_013a).unwrap();
        if point == "observer-after-ready" {
            // The paused process reads the release as soon as it exists.
            private::publish_new_durable(
                &fixture.data,
                "test-launch-release-mcp-before-release",
                b"mcp-before-release",
            )
            .unwrap();
        }

        if point == "mcp-after-release" {
            assert!(released);
            let startup = poll(STARTUP, "status after MCP termination", || {
                read_json(&path.with_extension("status"))
            });
            assert_eq!(startup["ok"], true);
            fixture.stop(cli);
        } else if released && point.starts_with("worker-") {
            let reply = mcp.reply(2, CLEANUP);
            assert_eq!(reply["structuredContent"]["ok"], true, "{reply}");
        } else if !released && point.starts_with("observer-") {
            let reply = mcp.reply(2, CLEANUP);
            assert_eq!(reply["structuredContent"]["ok"], false, "{reply}");
        }
        wait_exit(observer);
        if let Some(worker) = worker {
            wait_exit(worker);
        }
        if let Some(sidecar) = sidecar {
            wait_exit(sidecar);
        }
        if !released {
            assert!(!fixture.path.join("chain").exists(), "{point}");
        }
        println!(
            "terminated PID {} at {point}, committed={released}",
            process.pid
        );
    }

    for (point, deadline_fixture) in [
        ("observer-before-ready", None),
        ("worker-after-gate", Some(b"3".as_slice())),
    ] {
        let fixture = Fixture::new(bootstrap, deadline_fixture.is_some());
        private::stage(&fixture.data, "test-launch-cut", point.as_bytes()).unwrap();
        if let Some(seconds) = deadline_fixture {
            private::stage(&fixture.data, "test-launch-worker-timeout", seconds).unwrap();
        }
        let mut mcp = PendingMcp::start(&fixture, cli);
        mcp.call_start(&fixture.approval("node/start", "{}"));
        let paused = pause(&fixture, point);
        let reply = mcp.reply(2, CLEANUP + CLEANUP);
        let reply = &reply["structuredContent"];
        if deadline_fixture.is_some() {
            assert_eq!(reply["ok"], true, "{reply}");
            let record = saved_record(&fixture, reply["data"]["job_id"].as_str().unwrap());
            let saved = poll(CLEANUP, "stopped worker exit record", || {
                let saved = read_json(&record)?;
                saved["exit"].is_object().then_some(saved)
            });
            assert_ne!(saved["exit"]["code"], 0);
        } else {
            assert_eq!(reply["error"]["code"], "unavailable", "{reply}");
        }
        wait_exit(paused);
        assert!(!fixture.path.join("chain").exists(), "{point}");
    }
}
