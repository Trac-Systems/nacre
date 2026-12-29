#!/usr/bin/env python3
"""Check pinned inputs, native objects and same-revision CI evidence."""

import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path, PurePosixPath, PureWindowsPath
import re
import runpy
import struct
import subprocess
import sys
import tempfile
import urllib.request
from xml.etree import ElementTree as ET

ROOT = Path(__file__).resolve().parents[1]
MACHINES = {"x86_64-pc-windows-msvc": 0x8664, "aarch64-pc-windows-msvc": 0xAA64}
NATIVE = dict(zip(("windows-2025", "windows-11-arm"), MACHINES))
CROSS_RUNNERS = ("ubuntu-24.04", "macos-15")
UNIX = {
    "ubuntu-24.04": "x86_64-unknown-linux-gnu",
    "ubuntu-24.04-arm": "aarch64-unknown-linux-gnu",
    "macos-15": "aarch64-apple-darwin",
}
CELLS = (
    {("native", runner, target) for runner, target in NATIVE.items()}
    | {("cross", runner, target) for runner in CROSS_RUNNERS for target in MACHINES}
)
UNIX_CELLS = {("unix", runner, target) for runner, target in UNIX.items()}
MACOS_CELLS = {cell for cell in CELLS | UNIX_CELLS if cell[1] == "macos-15"}

NATIVE_STEPS = (
    "inputs", "tokenizer-inputs", "rust-setup", "toolchain", "python-setup", "sidecar-setup", "fetch",
    "format", "clippy", "build", "test-build", "randomx-dll", "traces", "python-tests",
    "test-list", "ignored-list", "fixture-setup", "tests", "host-crash-child", "store-crash-child",
    "remote-pipe", "rust-evidence", "owners", "shipping-cli", "fixture-verifier", "daemon-cli", "daemon",
    "bare-runtime", "sidecar-machines", "sidecar-tests", "sidecar-fixtures",
    "bare-loader", "node-loader", "sidecar-loader", "p2p-list", "p2p-ignored-list", "p2p-ordinary",
    "p2p-integration", "p2p-supervisor-rollover", "p2p-supervisor-seed-pins", "p2p-supervisor-cleanup",
    "ledger-cold-power", "archive-cold-power", "fixture-cleanup", "tree",
)
RUST_CAPTURES = ("test-list", "ignored-list", "tests")
REMOTE_PIPE = ("nacre-host", "test", "windows_pipe", "win_pipe_remote_rejection_with_same_owner_control")
FOCUSED_NATIVE = {
    "remote-pipe": REMOTE_PIPE,
    "host-crash-child": ("nacre-host", "test", "windows_commit", "win_guest_crash_replays_without_drop"),
    "store-crash-child": ("nacre-store", "lib", "nacre_store",
                          "disk::tests::reopen_after_every_install_and_rollback_io_boundary"),
}
NATIVE_NAMED_TESTS = {
    "shipping-cli": ("nacre", "cli", "shipping_cli_refuses_the_fixture_verifier"),
    "fixture-verifier": ("nacre", "cli", "fixture_verification_reports_completed_checks"),
    "daemon-cli": ("nacre", "cli", "unavailable_daemon_uses_the_temporary_home"),
    "p2p-supervisor-rollover": ("nacre-p2p", None, "win_supervisor_final_request_restarts"),
    "p2p-supervisor-seed-pins": ("nacre-p2p", None, "win_supervisor_seed_boundaries_and_path_pins"),
    "p2p-supervisor-cleanup": ("nacre-p2p", None, "win_supervisor_cleanup_deadline_holds_owner"),
}
DAEMON_TESTS = (
    "cli_and_authorized_mcp_report_transport_startup",
    "descriptor_exhaustion_is_reported_by_cli_and_settled_worker",
    "descriptor_shortage::first_sidecar_reader_errors_reach_human_json_and_mcp",
    "descriptor_shortage::startup_errors_reach_human_json_and_mcp",
    "descriptor_shortage::mcp_admission_and_observer_keep_the_error_or_published_job",
)
MACOS_DAEMON_TESTS = (
    "warm_start_preserves_upgrade_staging_descriptor_errors",
    "mcp_launch_reports_descriptor_exhaustion_before_a_job",
)
WINDOWS_FIXTURES = {
    "NACRE_TEST_FILE_ROOT", "NACRE_TEST_FILE_OTHER_ROOT", "NACRE_TEST_FILE_UNSUPPORTED_ROOT",
    "NACRE_TEST_CRASH_ROOT", "NACRE_TEST_QUOTA_ROOT", "NACRE_TEST_PIPE_EXCHANGE",
    "NACRE_TEST_ACL_EXCHANGE", "NACRE_TEST_STORE_ROOT", "NACRE_TEST_STORE_SHORT_ROOT",
    "NACRE_TEST_STORE_CASE_ROOT", "NACRE_TEST_STORE_POWER_ROOT", "NACRE_TEST_FIXTURE_ROOT",
    "NACRE_TEST_NTFS_ROOT", "NACRE_TEST_BARE", "NACRE_TEST_PYTHON",
}
FIXTURE_PANICS = {
    "checked local NTFS fixture root": "NACRE_TEST_FILE_ROOT",
    "NACRE_TEST_FILE_ROOT": "NACRE_TEST_FILE_ROOT",
    "NACRE_TEST_FILE_ROOT must name a checked local NTFS fixture root": "NACRE_TEST_FILE_ROOT",
    "second fixed NTFS volume": "NACRE_TEST_FILE_OTHER_ROOT",
    "disposable FAT/exFAT or removable volume": "NACRE_TEST_FILE_UNSUPPORTED_ROOT",
    "second SID exchange": "NACRE_TEST_ACL_EXCHANGE",
    "set the pipe observer exchange": "NACRE_TEST_PIPE_EXCHANGE",
    "set NACRE_TEST_QUOTA_ROOT to the writable NTFS quota fixture": "NACRE_TEST_QUOTA_ROOT",
    "set NACRE_TEST_STORE_POWER_DIRECTION to install or rollback": "NACRE_TEST_STORE_POWER_DIRECTION",
}
HOST_CRASH_CHILD = ("nacre-host", "test", "windows_commit", "powercut_guest_driver")
STORE_CRASH_CHILD = ("nacre-store", "lib", "nacre_store", "disk::tests::store_crash_child")
# Resolve the unwrap locations against the current source, scoped to the child
# and the function that reads each input.
FIXTURE_UNWRAPS = {
    HOST_CRASH_CHILD[-1]: ("crates/nacre-host/tests/windows_commit.rs", {
        "NACRE_TEST_CRASH_ROOT": "powercut_guest_driver",
    }),
    STORE_CRASH_CHILD[-1]: ("crates/nacre-store/src/disk/tests.rs", {
        "NACRE_TEST_STORE_POWER_ROOT": "store_crash_child",
        "NACRE_TEST_STORE_CRASH_ROOT": "store_crash_child",
        "NACRE_TEST_STORE_CRASH_REMOTE": "store_crash_child",
        "NACRE_TEST_STORE_CRASH_PATCH": "store_crash_child",
        "NACRE_TEST_STORE_CRASH_STEP": "store_crash_child",
        "NACRE_TEST_STORE_POWER_STEP": "exercise_power_case",
        "NACRE_TEST_STORE_POWER_ACK": "verify_power_case",
    }),
}
BARE_RESULT = "runtime floor tests passed 17"
STORE_ALIAS_TEST = ("nacre-store", "lib", "nacre_store",
                    "disk::tests::win_store_rejects_reparse_roots_and_duplicate_segment_ids")
STORE_ALIAS_OUTCOMES = (
    "existing short-name root expected=refused observed=Err",
    "case-sensitive root with two spellings expected=refused observed=Err",
)
CROSS_STEPS = ("setup", "fetch", "cargo-check", "objects")
CROSS_SKIP = "skipped: missing-msvc-sdk"
UNIX_STEPS = ("test-list", "ignored-list", "tests", "rust-evidence", "owners")
INTEGRATION_TESTS = {
    "local_publish_deliver_home_router_off", "local_publish_deliver_home_router_on",
    "pilot_private_pair", "pilot_private_pair_supervisor_restart",
    "relay_modes_are_unavailable", "supervisor_auth_restart_health_and_cleanup",
    "wrong_local_peer_and_second_start", "main_rejects_ready_false_and_premature_frames",
    "main_rejects_second_ready_and_reused_core_handle", "supervisor_delivers_full_domain_list",
    "main_refuses_wrong_server_before_start",
}
WINDOWS_INTEGRATION_TESTS = {
    "windows::win_sidecar_clock_and_domain_hex",
    "windows::win_sidecar_minimal_environment_private_pair_restart",
    "windows::win_supervisor_truncated_frame_retry_and_blocked_reader",
    "windows::win_supervisor_crash_reaps_grandchild",
}
JOB_CASES = {
    "jobs/status": ("c29/job_owners", "c29/retained_jobs"),
    "jobs/list": ("c29/job_owners", "c29/retained_jobs"),
    "jobs/cancel": ("c29/job_owners", "c29/retained_jobs"),
    "jobs/page": ("c30/result_owners", "c30/frozen_result"),
    "jobs/read": ("c30/result_owners", "c30/frozen_result"),
    "jobs/import": ("c31/import_owner", "c31/validated_import_refusal"),
}
OWNER_BINDINGS = ("cli", "http", "mcp")
# The receipt's rust_registries_match_c07 run checks its binary against these two
# files, so owners.json is checked against them at the same revision.
INTERFACE_DECLARATIONS = "reference/py/tests/interface_inventory.py"
PRODUCTION_ROUTES = "crates/nacre/tests/ops_matrix/production_routes.tsv"
OBJECT_OWNERS = {"aws-lc-sys", "blake3", "onig_sys", "nacre-randomx"}
SIDECAR_MARKERS = {
    BARE_RESULT: 1,
    "Bare NBE and framing tests passed": 2,
    "Single-chain control, data, gossip admission and digest vectors passed": 2,
    "Bare vendor imports, signing, key files, and persistent seen cache passed": 1,
    "Bare managed transport signed binary delivery over in-memory Protomux passed": 1,
    "Bare managed channel leave handles rejected promises and respects the flush option": 1,
    "Bare home router options passed for both constructors": 1,
    "mixed simultaneous opens peers 32; close peers 31; reconnect peers 32": 1,
    "Spec 11 startup transcripts passed": 1,
    "Seen recovery tests passed": 1,
    "Original trac-wallet and Bare transport adapter signatures match": 1,
}
LINUX_RUNNERS = {"ubuntu-24.04", "ubuntu-24.04-arm"}
MACOS_RUNNERS = {"macos-15"}
WINDOWS_RUNNERS = set(NATIVE)
PLATFORM_RUNNERS = {
    "linux": LINUX_RUNNERS,
    "unix": LINUX_RUNNERS | MACOS_RUNNERS,
    "windows": WINDOWS_RUNNERS,
    "macos": MACOS_RUNNERS,
    "linux-windows": LINUX_RUNNERS | WINDOWS_RUNNERS,
    "macos-windows": MACOS_RUNNERS | WINDOWS_RUNNERS,
}
HOST_PLATFORM_TESTS = ROOT / "ci/tests/host-platform-tests.json"
MACOS_VERSION = re.compile(r"[0-9]+(?:\.[0-9]+)+")
BARE_ADDONS = (
    "bare-abort", "bare-buffer", "bare-crypto", "bare-dns", "bare-fs", "bare-hrtime",
    "bare-inspect", "bare-os", "bare-path", "bare-pipe", "bare-signals", "bare-stdio",
    "bare-structured-clone", "bare-subprocess", "bare-tcp", "bare-tty", "bare-type", "bare-url",
    "sodium-native", "udx-native",
)
NODE_ADDONS = ("sodium-native", "udx-native")


def addon_paths(arch, runtime):
    names, extension = (BARE_ADDONS, "bare") if runtime == "Bare" else (NODE_ADDONS, "node")
    return {f"{name}/prebuilds/win32-{arch}/{name}.{extension}" for name in names}


def installed_addon_paths(arch):
    return addon_paths(arch, "Bare") | addon_paths(arch, "Node") | {
        f"trac-crypto-api/node_modules/bare-fs/prebuilds/win32-{arch}/bare-fs.bare",
    }
TOKENIZER_BASE = (
    "https://huggingface.co/zai-org/GLM-5.3-Flash/resolve/"
    "eb9eb208eb0d988989d07a6a12d0fdeb5f52574a/"
)
TOKENIZER_FILES = {
    "tokenizer.json": (20217442, "19e773648cb4e65de8660ea6365e10acca112d42a854923df93db4a6f333a82d"),
    "tokenizer_config.json": (761, "98b1271574f41abf89427ae2dda030d94dc9478f0edc5a8bd240db213c6fd5fc"),
    "chat_template.jinja": (10950, "0c4099f3382d6c92700dfb99725025360966fd73032f0ecf32377c0d9e6309c5"),
}
# Complete upstream notice retained in crates/nacre-text/TOKENIZER-LICENSE.
TOKENIZER_NOTICE = (1070, "30b85b6b9659f2e78aa259f8faf5d920a68dee7c9ced3fa6dba1f19f2bc4fca1")


def require(condition, message):
    if not condition:
        raise ValueError(message)


class ReceiptError(ValueError):
    def __init__(self, code, message):
        self.code = code
        super().__init__(f"{code}: {message}")


def git(*args):
    return subprocess.check_output(["git", "-C", str(ROOT), *args])


def raw_pin(name):
    parts = name.split("/")
    return (
        name.startswith(("spec/", "third_party/randomx/", "sidecar/vendor/", "sidecar/scripts/patches/"))
        or "fixtures" in parts or "reference" in parts or name == "sidecar/test/unicode16-vectors.tsv"
    )


def compare_blob(name, data, expected, algorithm):
    observed = hashlib.new(algorithm, f"blob {len(data)}\0".encode() + data).hexdigest()
    require(observed == expected, f"{name}: Git blob expected {expected}, observed {observed}")


def raw_pins():
    algorithm = git("rev-parse", "--show-object-format").decode().strip()
    count = 0
    for entry in git("ls-tree", "-r", "-z", "HEAD").split(b"\0")[:-1]:
        info, raw_name = entry.split(b"\t", 1)
        mode, _, oid = info.decode("ascii").split()
        name = os.fsdecode(raw_name)
        if raw_pin(name):
            path = ROOT / name
            require(mode in ("100644", "100755") and not path.is_symlink(),
                    f"{name}: expected a regular pinned file")
            compare_blob(name, path.read_bytes(), oid, algorithm)
            count += 1
    require(count > 0, "no raw pins found")
    for entry in git("ls-files", "--eol", "-z").split(b"\0")[:-1]:
        info, raw_name = entry.split(b"\t", 1)
        indexed, working, *_ = info.split()
        name = os.fsdecode(raw_name)
        if not raw_pin(name) and indexed in (b"i/lf", b"i/none"):
            require(working == b"w/" + indexed[2:], f"{name}: {os.fsdecode(info)}")
            require(not (ROOT / name).read_bytes().startswith(b"\xef\xbb\xbf"),
                    f"{name}: unexpected UTF-8 BOM")
    manifests = sorted((ROOT / "spec/traces").rglob("SHA256SUMS"))
    require(manifests, "no trace checksum manifests found")
    for manifest in manifests:
        for line in manifest.read_text(encoding="ascii").splitlines():
            expected, name = line.split("  ", 1)
            require(Path(name).name == name, f"invalid trace manifest entry: {name}")
            observed = hashlib.sha256(manifest.with_name(name).read_bytes()).hexdigest()
            require(observed == expected, f"{manifest.parent.name}/{name}: {expected} != {observed}")
    subprocess.run([sys.executable, "-B", ROOT / "third_party/randomx/verify_vendor.py"], check=True)
    print(f"Verified {count} raw Git blobs, checkout LF and {len(manifests)} trace manifests")


def stage_tokenizer(directory, fetch):
    def stage(path, name, size, digest):
        require(not path.is_symlink(), f"Tokenizer input is a symbolic link: {path}")
        download = fetch and not path.exists()
        source = (urllib.request.urlopen(TOKENIZER_BASE + name, timeout=60)
                  if download else path.open("rb", buffering=0))
        with source:
            data = source.read(size + 1)
        require(len(data) == size, f"Tokenizer input {name}: expected {size} bytes, observed {len(data)}")
        observed = hashlib.sha256(data).hexdigest()
        require(observed == digest, f"Tokenizer input {name}: SHA-256 expected {digest}, observed {observed}")
        if download:
            with tempfile.TemporaryDirectory(dir=path.parent) as temp:
                staged = Path(temp) / path.name
                staged.write_bytes(data)
                staged.replace(path)
        print(f"Tokenizer input {name}: {size} bytes, SHA-256 {digest}")

    directory.mkdir(parents=True, exist_ok=True)
    for name, (size, digest) in TOKENIZER_FILES.items():
        stage(directory / name, name, size, digest)
    stage(directory.parent / "ZAI-LICENSE", "LICENSE", *TOKENIZER_NOTICE)


def machine(path):
    with path.open("rb") as binary:
        header = binary.read(20)
        require(len(header) == 20, f"{path}: truncated object header")
        if header.startswith(b"MZ"):
            binary.seek(0x3C)
            offset = binary.read(4)
            require(len(offset) == 4, f"{path}: missing PE offset")
            binary.seek(int.from_bytes(offset, "little"))
            pe = binary.read(6)
            require(pe[:4] == b"PE\0\0" and len(pe) == 6, f"{path}: missing PE signature")
            return int.from_bytes(pe[4:6], "little")
        offset = 6 if header.startswith(b"\0\0\xff\xff") else 0
        return int.from_bytes(header[offset:offset + 2], "little")


def check_machine(path, target):
    expected = MACHINES[target]
    actual = machine(path)
    require(actual == expected, f"{path.name}: expected COFF machine 0x{expected:04X}, observed 0x{actual:04X}")
    print(f"{path.name}: COFF machine 0x{actual:04X}")


def sidecar_machines(modules, target):
    arch = "x64" if target.startswith("x86_64") else "arm64"
    platform = f"win32-{arch}"
    required = installed_addon_paths(arch)
    found, problems = set(), []
    for path in sorted(modules.rglob("*")):
        relative = path.relative_to(modules)
        if platform not in relative.parts or path.suffix.lower() not in (".bare", ".node", ".dll"):
            continue
        found.add(relative.as_posix())
        try:
            with path.open("rb") as binary:
                require(binary.read(2) == b"MZ", "expected a PE image")
            check_machine(path, target)
            print(f"  {relative.as_posix()}")
        except (OSError, ValueError) as error:
            problems.append(f"{relative.as_posix()}: {error}")
    if required - found:
        problems.append(f"missing {platform} addon files: {sorted(required - found)}")
    require(not problems, "\n".join(problems))


def sidecar_machine_evidence(log, target):
    arch = "x64" if target.startswith("x86_64") else "arm64"
    output = read_log(log)
    paths = re.findall(r"^([^\n]+): COFF machine (0x[0-9A-F]+)\n  (\S+)$", output, re.M)
    found = Counter(path for name, machine, path in paths
                    if Path(path).name == name and machine == f"0x{MACHINES[target]:04X}")
    missing = {path for path in installed_addon_paths(arch) if found[path] != 1}
    require(len(paths) == len(found) and not missing,
            f"{log.name}: absent, duplicate or wrong-machine addon evidence: {sorted(missing)}")


def cross_objects(build, target, readobj, ar, partial):
    expected = MACHINES[target]
    require(build.is_dir(), f"missing native build directory: {build}")
    owners = set()
    for path in sorted(build.glob("*/out/**/*")):
        if path.suffix.lower() not in (".a", ".lib", ".o", ".obj") or not path.is_file():
            continue
        owner = path.relative_to(build).parts[0].rsplit("-", 1)[0]
        with path.open("rb") as binary:
            archive = binary.read(8) in (b"!<arch>\n", b"!<thin>\n")
        # readobj can silently omit an archive entry it cannot recognize.
        listing = subprocess.check_output([ar, "t", path], text=True) if archive else None
        member_count = len(listing.splitlines()) if archive else 1
        output = subprocess.check_output([readobj, "--file-headers", path], text=True)
        members = re.split(r"^File: ", output, flags=re.M)[1:]
        require(member_count and len(members) == member_count,
                f"{path}: expected {member_count} object header(s), read {len(members)}")
        for member in members:
            formats = re.findall(r"^Format: (.+)$", member, re.M)
            machines = re.findall(r"^\s*Machine: IMAGE_FILE_MACHINE_\w+ \(0x([0-9A-Fa-f]+)\)$", member, re.M)
            require(len(formats) == 1 and formats[0].startswith("COFF-")
                    and len(machines) == 1 and int(machines[0], 16) == expected,
                    f"{path}: expected COFF 0x{expected:04X}\n{member}")
        owners.add(owner)
        print(f"{owner}/{path.name}: {member_count} COFF header(s), machine 0x{expected:04X}")
    require(owners, f"no native objects found in {build}")
    if not partial:
        require_object_owners(owners)


def require_object_owners(owners):
    require(OBJECT_OWNERS <= owners, f"missing native objects from {sorted(OBJECT_OWNERS - owners)}")


def object_evidence(log, target):
    owners = set()
    expected = MACHINES[target]
    for line in read_log(log).splitlines():
        if not line.strip():
            continue
        match = re.fullmatch(r"([^/]+)/[^/]+: [1-9][0-9]* COFF header\(s\), machine 0x([0-9A-Fa-f]{4})", line)
        require(match and int(match[2], 16) == expected,
                f"{log.name}: expected COFF 0x{expected:04X} evidence, observed {line!r}")
        owners.add(match[1])
    require_object_owners(owners)


def vfs_overlay(output, includes):
    def directory(path):
        entries = sorted(path.iterdir())
        require(len(entries) == len({p.name.lower() for p in entries}),
                f"case collision in SDK include directory {path}")
        return {
            "name": path.name, "type": "directory",
            "contents": [
                directory(p) if p.is_dir() else
                {"name": p.name, "type": "file", "external-contents": str(p)}
                for p in entries
            ],
        }

    roots = [dict(directory(path), name=str(path)) for path in includes]
    write_json(output, {"version": 0, "case-sensitive": False, "roots": roots})
    print(f"Case-insensitive SDK overlay for {len(roots)} include roots")


def write_json(path, value):
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def read_log(path):
    output = path.read_text(encoding="utf-8-sig")
    require("\0" not in output, f"{path.name}: unexpected NUL byte")
    return output


RUST_RESULT = re.compile(
    r"test result: ok\. (\d+) passed; (\d+) failed; (\d+) ignored; "
    r"(\d+) measured; (\d+) filtered out; finished in \d+(?:\.\d+)?s"
)
RUST_LIST_RESULT = re.compile(r"(\d+) tests?, (\d+) benchmarks?")
SERIAL_TEST = ("--test-threads=1", "--show-output")
RUST_COMPLETION = "CI Cargo command completed: "
PHASE_COMPLETION = "CI phase completed: "
# The other phases have dedicated completion evidence (Cargo/libtest,
# fixture status, native objects, or matching runtime captures).
PHASE_COMPLETIONS = {
    "native": {
        "inputs", "tokenizer-inputs", "rust-setup", "toolchain", "python-setup", "sidecar-setup", "fetch",
        "format", "clippy", "test-build", "traces", "rust-evidence", "owners", "daemon",
        "sidecar-fixtures", "bare-loader", "node-loader", "sidecar-loader", "ledger-cold-power", "archive-cold-power",
    },
    "cross": {"setup", "fetch", "cargo-check"},
    "unix": {"rust-evidence", "owners"},
}
ARCHITECTURE_TARGET = re.compile(r"(?:aarch64|x86_64|i[3-6]86|arm\w*|riscv\w*)-[\w]+(?:-[\w]+)+")


def cargo_executable_path(log, executable, target):
    windows = target in MACHINES
    if windows:
        normalized = executable.replace("/", "\\").casefold()
        # Cargo can print a local drive path with the Win32 long-path prefix.
        if re.match(r"^\\\\\?\\[a-z]:\\", normalized):
            normalized = normalized[4:]
        path = PureWindowsPath(normalized)
    else:
        path = PurePosixPath(executable.replace("\\", "/"))
    # Cargo places explicit targets just above the profile directory.
    directories = path.parts[:-1]
    if directories[-1:] == ("deps",):
        directories = directories[:-1]
    explicit = directories[-2] if len(directories) >= 2 else ""
    if (windows and (explicit != target or path.suffix != ".exe")) or (
        ARCHITECTURE_TARGET.fullmatch(explicit) and explicit != target
    ):
        expected = f"native Windows harnesses for {target}" if windows else f"harnesses for {target}"
        raise ReceiptError("wrong_cargo_target", f"{log.name}: expected {expected}, observed {executable}")
    return path


def same_cargo_executable(artifact, running):
    if artifact == running:
        return True
    # Cargo may report a workspace-relative Running path for an absolute
    # compiler artifact. Match every reported component in that case.
    parts = running.parts
    while parts[:1] == ("..",):
        parts = parts[1:]
    return artifact.is_absolute() and not running.is_absolute() and artifact.parts[-len(parts):] == parts


def cargo_command(mode, target=None):
    if mode in FOCUSED_NATIVE:
        package, kind, harness, case = FOCUSED_NATIVE[mode]
        selector = ["--lib"] if kind == "lib" else ["--test", harness]
        return ["cargo", "test", "--locked", "--target", target, "-p", package, *selector,
                "--message-format=json-render-diagnostics", "--", case, "--exact", "--show-output"]
    args = ["cargo", "test", "--workspace", "--locked", "--message-format=json-render-diagnostics"]
    if target:
        args.extend(("--target", target))
    args.extend({
        "test-list": ("--", "--list"),
        "ignored-list": ("--", "--ignored", "--list"),
        "tests": ("--no-fail-fast", "--", "--show-output"),
    }[mode])
    if target and mode == "tests":
        args.extend(("--skip", REMOTE_PIPE[-1]))
    return args


def rust_metadata(output):
    # Metadata describes doctest-enabled workspace targets independently of
    # the harness headings in the three runs (including empty doctest suites).
    data = json.loads(subprocess.check_output(
        ["cargo", "metadata", "--locked", "--no-deps", "--format-version", "1"], cwd=ROOT))
    members = set(data["workspace_members"])
    write_json(output, sorted(
        (package["name"], "doc", target["name"])
        for package in data["packages"] if package["id"] in members
        for target in package["targets"] if target["doctest"]
    ))


def rust_capture(directory, name):
    log = directory / f"{name}.log"
    lines = read_log(log).splitlines()
    expected = RUST_COMPLETION + name
    require(lines and lines[-1] == expected
            and sum(line.startswith(RUST_COMPLETION) for line in lines) == 1,
            f"{log.name}: expected one terminal Cargo completion record for {name}")
    return "\n".join(lines[:-1])


def check_rust_failures(output, log):
    require(not re.search(r"^\s*(?:test result: FAILED\b|FAILED\s*$|error: test failed\b)",
                          output, re.M), f"{log.name}: Rust test run failed")


def rustdoc_name(name):
    return name.removesuffix(" - compile fail").removesuffix(" - should panic")


def outside_test_stdout(output, log):
    # libtest puts captured stdout between two successes headings. A parent
    # can print its own subprocess's libtest report here.
    sections = re.split(r"^successes:\n\n(.*?)^successes:\n", output, flags=re.M | re.S)
    for preceding, captured in zip(sections[::2], sections[1::2]):
        harness = re.split(r"^[ \t]*(Running .+|Doc-tests \S+)\n", preceding, flags=re.M)
        passed = set(re.findall(r"^test (.+) \.\.\. ok$", harness[-1], re.M))
        if len(harness) > 1 and harness[-2].startswith("Doc-tests "):
            passed = {rustdoc_name(name) for name in passed}
        preface, *blocks = re.split(r"^---- (.+) stdout ----\n", captured, flags=re.M)
        require(not preface.strip(), f"{log.name}: unexpected text before captured test stdout")
        seen = set()
        for parent, child_output in zip(blocks[::2], blocks[1::2]):
            require(parent in passed and parent not in seen,
                    f"{log.name}: unexpected stdout for {parent}")
            seen.add(parent)
            runs = re.findall(r"^running (\d+) tests?$", child_output, re.M)
            rows = re.findall(r"^test (.+?) \.\.\. (.*)$", child_output, re.M)
            results = re.findall(r"^test result:.*$", child_output, re.M)
            if not (runs or rows or results):
                continue
            summary = RUST_RESULT.fullmatch(results[0]) if len(results) == 1 else None
            trailer = child_output.split(results[0], 1)[0].rstrip() if summary else ""
            require(runs == ["1"] and len(rows) == 1 and rows[0][0] == parent
                    and not re.match(r"FAILED\b|ignored\b", rows[0][1])
                    and (rows[0][1] == "ok" or trailer.endswith("\nok"))
                    and summary and tuple(map(int, summary.groups()[:4])) == (1, 0, 0, 0),
                    f"{log.name}: expected one successful subprocess execution of {parent} in its stdout")
    return "".join(sections[::2])


def fixture_unwrap_sites(thread):
    path, variables = FIXTURE_UNWRAPS[thread]
    source = (ROOT / path).read_text(encoding="utf-8")
    sites = {}
    for variable, function in variables.items():
        body = re.search(rf"^fn {function}\([^\n]*\{{\n(.*?)^\}}$", source, re.M | re.S)
        require(body, f"{path}: missing crash fixture function {function}")
        calls = list(re.finditer(
            rf'std::env::(var_os|var)\("{variable}"\)\s*\.(unwrap)\(\)', body[1]))
        require(len(calls) == 1, f"{path}: expected one {variable} unwrap in {function}")
        call = calls[0]
        offset = body.start(1) + call.start(2)
        message = ("called `Option::unwrap()` on a `None` value" if call[1] == "var_os"
                   else "called `Result::unwrap()` on an `Err` value: NotPresent")
        sites[(source.count("\n", 0, offset) + 1, offset - source.rfind("\n", 0, offset))] = (
            variable, re.escape(message), "missing")

        if variable in ("NACRE_TEST_STORE_CRASH_STEP", "NACRE_TEST_STORE_POWER_STEP"):
            remainder = body[1][call.end():]
            pattern = (r"^\s*\.parse\(\)\s*\.(unwrap)\(\)" if variable == "NACRE_TEST_STORE_CRASH_STEP"
                       else r"\bstep\.parse::<usize>\(\)\.(unwrap)\(\)")
            parses = list(re.finditer(pattern, remainder))
            require(len(parses) == 1, f"{path}: expected one {variable} parse unwrap")
            offset = body.start(1) + call.end() + parses[0].start(1)
            sites[(source.count("\n", 0, offset) + 1, offset - source.rfind("\n", 0, offset))] = (
                variable, r"called `Result::unwrap\(\)` on an `Err` value: "
                r"ParseIntError \{ kind: (?:Empty|InvalidDigit|PosOverflow) \}", "invalid")
    return path, sites


def check_native_fixture_panics(output, log, *, reject_other_panics=False):
    messages = "|".join(re.escape(message) for message in FIXTURE_PANICS)
    for line in output.splitlines():
        match = re.fullmatch(rf"(?:.*\bpanicked at .+:\d+:\d+:\s*)?\s*({messages})\s*", line)
        if match:
            raise ValueError(f"{log.name}: missing or invalid Windows fixture {FIXTURE_PANICS[match[1]]}: {match[1]}")
    for thread, location, number, column, message in re.findall(
        r"\bthread '([^'\n]+)' (?:\(\d+\) )?panicked at ([^\n]+?):(\d+):(\d+):"
        r"[ \t]*(?:\n[ \t]*)?([^\n]*)",
        output,
    ):
        if thread not in FIXTURE_UNWRAPS:
            require(not reject_other_panics, f"{log.name}: unexpected Rust panic in {thread}: {message}")
            continue
        path, sites = fixture_unwrap_sites(thread)
        location = location.replace("\\", "/")
        site = sites.get((int(number), int(column)))
        if (location == path or location.endswith("/" + path)) and site:
            variable, expected, problem = site
            if re.fullmatch(expected, message):
                raise ValueError(f"{log.name}: {problem} Windows fixture {variable}: {message}")
        raise ValueError(f"{log.name}: unexpected Windows crash child panic in {thread} at "
                         f"{location}:{number}:{column}: {message}")


def cargo_rows(log, listing, output=None, *, harnesses=None, filtered=None, focused=False, target=None):
    artifacts, docs, rows = {}, {}, {}
    owner = None
    build_finished = 0
    counts = Counter()
    summaries = 0
    running = None
    pattern = r"(.+): (test|benchmark)" if listing else r"test (.+) \.\.\. (ok|FAILED|ignored(?:, .*)?)"

    def executable_path(value):
        return (cargo_executable_path(log, value, target) if target else
                PurePosixPath(value.replace("\\", "/")))

    def finish_harness():
        if harnesses is not None and owner is not None:
            require(summaries and not counts and running is None,
                    f"{log.name}: incomplete Cargo harness {owner}")
            require(owner not in harnesses, f"{log.name}: duplicate Cargo harness {owner}")
            harnesses.add(owner)

    if output is None:
        output = read_log(log)
    if harnesses is not None:
        check_rust_failures(output, log)
    if not listing:
        output = outside_test_stdout(output, log)
    if target and re.search(r"^\s*(?:error(?:\[[^\]]+\])?:|fatal:)", output, re.M):
        raise ReceiptError("failed_cargo_capture", f"{log.name}: Cargo error diagnostic")
    for line in output.splitlines():
        if line.startswith("{"):
            try:
                row = json.loads(line)
            except json.JSONDecodeError:
                continue
            reason = row.get("reason")
            if reason == "build-finished":
                require(row.get("success") is True, f"{log.name}: unsuccessful Cargo build-finished event")
                build_finished += 1
            if reason == "compiler-message" and row.get("message", {}).get("level") == "error":
                raise ValueError(f"{log.name}: Cargo compiler error")
            if reason != "compiler-artifact":
                continue
            kind, name = row["target"]["kind"][0], row["target"]["name"]
            package = row["package_id"].split("#")[-1].split("@")[0]
            # Path package IDs with no explicit package name use the directory
            # name before the fragment (e.g. .../nacre#0.0.1).
            if re.match(r"^\d", package):
                package = row["package_id"].split("#")[0].rstrip("/").rsplit("/", 1)[-1]
            if kind in ("lib", "rlib", "proc-macro"):
                docs[name.replace("-", "_")] = (package, "doc", name)
            if row["profile"]["test"] and row["executable"]:
                path = executable_path(row["executable"])
                artifact = ((package, kind, name), path)
                if target and artifacts.get(path.name, artifact) != artifact:
                    raise ReceiptError("ambiguous_cargo_artifact", f"{log.name}: conflicting records for {path.name}")
                artifacts[path.name] = artifact
            continue
        runner = re.match(r"\s*Running .+? \((.+)\)$", line)
        doc_runner = re.match(r"\s*Doc-tests (\S+)$", line)
        if runner or doc_runner:
            finish_harness()
            if runner:
                path = executable_path(runner[1])
                owner, artifact = artifacts.get(path.name, (None, None))
                if target and (artifact is None or not same_cargo_executable(artifact, path)):
                    raise ReceiptError("wrong_cargo_artifact", f"{log.name}: Running {path} does not match {artifact}")
            else:
                owner = docs.get(doc_runner[1])
            if harnesses is not None:
                require(owner is not None, f"{log.name}: unknown Cargo harness: {line}")
                summaries = 0
        if harnesses is not None:
            start = re.fullmatch(r"running (\d+) tests?", line) if not listing else None
            if start:
                require(owner is not None and running is None and not counts
                        and (summaries == 0 or owner[1] == "doc"),
                        f"{log.name}: unexpected start of a Cargo test run: {line}")
                running = int(start[1])
            summary = (RUST_LIST_RESULT if listing else RUST_RESULT).fullmatch(line)
            if summary:
                observed = tuple(map(int, summary.groups()))
                expected = ((counts["test"], counts["benchmark"]) if listing
                            else (counts["ok"], 0, counts["ignored"], 0, (filtered or {}).get(owner, 0)))
                # Focused package invocations can use a different feature set
                # from the workspace. Require exactly the selected row below.
                valid_summary = observed[:4] == expected[:4] if focused else observed == expected
                require(owner is not None and valid_summary and
                        (summaries == 0 or owner[1] == "doc")
                        and (running is None or running == sum(observed[:4])),
                        f"{log.name}: {owner} summary expected {expected} from rows, observed {observed}")
                summaries += 1
                counts.clear()
                running = None
        match = re.fullmatch(pattern, line)
        if match:
            require(owner is not None, f"{log.name}: missing Cargo target for {match[1]!r}")
            name = match[1].replace("\\", "/")
            if owner[1] == "doc" and not listing:
                # rustdoc adds the mode to execution lines only.
                name = rustdoc_name(name)
            key = (*owner, name)
            require(key not in rows, f"{log.name}: duplicate test {key}")
            status = match[2].split(",")[0]
            counts[status] += 1
            rows[key] = "listed" if listing else status
    finish_harness()
    if harnesses is not None:
        require(build_finished == 1, f"{log.name}: expected one Cargo build-finished event, observed {build_finished}")
        missing = {owner for owner, _ in artifacts.values()} - harnesses
        require(not missing, f"{log.name}: missing Cargo harnesses: {sorted(missing)}")
        last = output.rstrip().splitlines()[-1]
        terminal = RUST_LIST_RESULT if listing else RUST_RESULT
        require(terminal.fullmatch(last), f"{log.name}: expected a terminal Cargo harness summary, observed {last!r}")
    return rows


def rust_listings(directory, *, captures=None, target=None):
    listed_harnesses, ignored_harnesses = set(), set()
    if captures is None:
        captures = {}
    tests = cargo_rows(directory / "test-list.log", listing=True,
                       output=captures.get("test-list"), harnesses=listed_harnesses, target=target)
    ignored = cargo_rows(directory / "ignored-list.log", listing=True,
                         output=captures.get("ignored-list"), harnesses=ignored_harnesses, target=target)
    require(tests, "Cargo listed zero tests")
    require(listed_harnesses == ignored_harnesses,
            f"Cargo listing harnesses differ: missing {sorted(listed_harnesses - ignored_harnesses)}, "
            f"extra {sorted(ignored_harnesses - listed_harnesses)}")
    require(ignored.keys() <= tests.keys(), f"ignored tests absent from list: {sorted(ignored.keys() - tests.keys())}")
    return tests, ignored, listed_harnesses


def focused_native_result(directory, name, target=None):
    log = directory / f"{name}.log"
    output = rust_capture(directory, name)
    check_native_fixture_panics(output, log, reject_other_panics=name != "remote-pipe")
    if target:
        command = subprocess.list2cmdline(cargo_command(name, target))
        require([line for line in output.splitlines() if line.startswith("cargo ")] == [command],
                f"{log.name}: expected Cargo command {command!r}")
    case = FOCUSED_NATIVE[name]
    rows = cargo_rows(log, listing=False, output=output, harnesses=set(), focused=True, target=target)
    require(rows == {case: "ok"}, f"{log.name}: expected a single passing {case[-1]}")
    if name == "remote-pipe":
        outcome = "same-SID remote control/API/sidecar opens: expected success/access denied/access denied, observed [0, 5, 5]"
        require(output.splitlines().count(outcome) == 1, f"{log.name}: missing verified remote control and denials")
    check_runtime_skips(output)
    return rows


def rust_results(directory, *, write_inventory=False, native=False, allow_open_remote=False, target=None):
    if native:
        log = directory / "tests.log"
        check_native_fixture_panics(read_log(log), log)
    captures = {name: rust_capture(directory, name) for name in RUST_CAPTURES}
    tests, ignored, listed_harnesses = rust_listings(directory, captures=captures, target=target)
    log = directory / "tests.log"
    output = captures["tests"]
    executed_harnesses = set()
    executed = cargo_rows(log, listing=False, output=output, harnesses=executed_harnesses,
                          filtered={REMOTE_PIPE[:3]: 1} if native else None, target=target)
    workspace_passed = "ok" in executed.values()
    rows = load(directory / "rust-doctests.json")
    require(isinstance(rows, list) and all(
        isinstance(row, list) and len(row) == 3 and row[1] == "doc"
        and all(isinstance(part, str) and part for part in row) for row in rows
    ), "rust-doctests.json: expected doctest harness IDs from Cargo metadata")
    expected_docs = set(map(tuple, rows))
    require(len(rows) == len(expected_docs), "rust-doctests.json: duplicate doctest harness")
    for name, harnesses in (("listings", listed_harnesses), ("execution", executed_harnesses)):
        observed = {owner for owner in harnesses if owner[1] == "doc"}
        require(expected_docs == observed,
                f"Cargo {name} doctest harnesses: missing {sorted(expected_docs - observed)}, "
                f"extra {sorted(observed - expected_docs)}")
    require(listed_harnesses == executed_harnesses,
            f"Cargo execution harnesses differ: missing {sorted(listed_harnesses - executed_harnesses)}, "
            f"extra {sorted(executed_harnesses - listed_harnesses)}")
    if native:
        for child in (HOST_CRASH_CHILD, STORE_CRASH_CHILD):
            require(child in ignored, f"Expected {child[-1]} as an ignored crash child in the listing")
        require(REMOTE_PIPE in tests and REMOTE_PIPE not in ignored and REMOTE_PIPE not in executed,
                f"Expected {REMOTE_PIPE[-1]} in the listing and the separate remote-pipe run")
        for step, case in FOCUSED_NATIVE.items():
            if step == "remote-pipe" and allow_open_remote:
                status = load(directory / "result.json")["steps"].get(step)
                if status != 0:
                    executed[case] = "open"
                    continue
            rows = focused_native_result(directory, step, target)
            if step == "remote-pipe":
                executed.update(rows)
    if write_inventory:
        write_json(directory / "tests.json", [
            {"id": key, "status": executed.get(key, "missing"), "ignored": key in ignored}
            for key in sorted(tests)
        ])
    check_runtime_skips(output)
    require(tests.keys() == executed.keys(),
            f"test execution differs from inventory: missing {sorted(tests.keys() - executed.keys())}, "
            f"extra {sorted(executed.keys() - tests.keys())}")
    failures = [key for key, status in executed.items()
                if status != ("ignored" if key in ignored else "ok")
                and (key, status) != (REMOTE_PIPE, "open")]
    require(not failures, f"unexpected Rust test results: {failures}")
    require(workspace_passed, f"{log.name}: expected at least one passing Rust test")
    return executed


def rust_evidence(directory, *, need_store_aliases=False, target=None):
    executed = rust_results(directory, write_inventory=True, native=need_store_aliases, allow_open_remote=True,
                            target=target)
    if need_store_aliases:
        store_alias_outcomes(directory / "tests.log", executed)
    print(f"Rust inventory and execution: {len(executed)} listed, "
          f"{sum(status == 'ignored' for status in executed.values())} explicitly ignored, "
          f"{sum(status == 'open' for status in executed.values())} open")


def check_runtime_skips(output):
    for line in output.splitlines():
        require(not re.search(
            r'^\s*(?:skipping\b|skipped:|bind skipped:)|"status"\s*:\s*"skip"|NACRE_TEST_ALLOW_BIND_SKIP=1|'
            r'^Bind unavailable for |\[bind skipped\]|Socket bind unavailable|sandbox bind skip', line, re.I
        ), f"runtime skip: {line}")


def selected_cargo_log(log, target, cargo_args, test_args, harness):
    output = read_log(log)
    check_runtime_skips(output)
    check_rust_failures(output, log)
    check_native_fixture_panics(output, log, reject_other_panics=True)
    require(not re.search(r"^\s*(?:error(?:\[\w+\])?:|fatal:)", output, re.M),
            f"{log.name}: Cargo error diagnostic")
    lines = output.rstrip().splitlines()
    commands = [line for line in lines if line.startswith("cargo ")]
    command = " ".join(("cargo", "test", "--locked", *(("--target", target) if target else ()),
                        *cargo_args, "--", *test_args))
    require((not target and not commands) or commands == [command],
            f"{log.name}: expected Cargo command {command!r}, observed {commands}")
    runs = list(re.finditer(r"^\s*Running (.+?) \((.+)\)$", output, re.M))
    require(len(runs) == 1 and runs[0][1].replace("\\", "/") == harness
            and runs[0][2].lower().endswith(".exe") == bool(target),
            f"{log.name}: expected the {target or 'Unix'} {harness} harness")
    if target:
        cargo_executable_path(log, runs[0][2], target)
    require(not re.search(r"^(?:running \d+ tests?\s*$|test |\S+: (?:test|benchmark)\s*$|\d+ tests?, )",
                          output[:runs[0].start()], re.M),
            f"{log.name}: libtest output precedes the Cargo harness")
    return output[runs[0].end():].rstrip().splitlines()


def check_selected_names(log, expected, observed, label):
    observed = Counter(observed)
    require(expected and observed == expected,
            f"{log.name}: {label}: missing {sorted((expected - observed).elements())}; "
            f"unexpected {sorted((observed - expected).elements())}")


def integration_listing(log, target, ignored, expected):
    flags = ("--ignored", "--list") if ignored else ("--list",)
    lines = selected_cargo_log(log, target, ("-p", "nacre-p2p", "--test", "integration"),
                               flags, "tests/integration.rs")
    entries = [match.groups() for line in lines if (match := re.fullmatch(r"(\S+): (test|benchmark)", line))]
    check_selected_names(log, Counter((name, "test") for name in expected), entries, "integration listing")
    summary = RUST_LIST_RESULT.fullmatch(lines[-1]) if lines else None
    require(summary and tuple(map(int, summary.groups())) == (len(entries), 0)
            and sum(bool(RUST_LIST_RESULT.fullmatch(line)) for line in lines) == 1,
            f"{log.name}: expected one final listing of {len(expected)} tests and zero benchmarks")
    return {name for name, _ in entries}


def named_test_result(log, lines, passed, *, ignored=(), filtered=None):
    expected = Counter((name, "ok") for name in passed) + Counter((name, "ignored") for name in ignored)
    lines = outside_test_stdout("\n".join(lines), log).splitlines()
    rows = []
    for line in lines:
        match = re.fullmatch(r"test (\S+) \.\.\. (.+)", line)
        if match:
            status = match[2]
            rows.append((match[1], "ignored" if status.startswith("ignored, ") else status))
    check_selected_names(log, expected, rows, "named test outcomes")
    running = [int(match[1]) for line in lines if (match := re.fullmatch(r"running (\d+) tests?", line))]
    require(running == [len(expected)], f"{log.name}: expected to run {len(expected)} tests, observed {running}")
    summary = RUST_RESULT.fullmatch(lines[-1]) if lines else None
    require(passed and summary and tuple(map(int, summary.groups()[:4])) == (len(passed), 0, len(ignored), 0)
            and (filtered is None or int(summary[5]) == filtered)
            and sum(line.startswith("test result:") for line in lines) == 1,
            f"{log.name}: expected one final success summary for {len(passed)} passes, "
            f"{len(ignored)} ignores and {filtered if filtered is not None else 'any number of'} filtered tests")


def integration(log, target=None):
    folder = log.parent
    ordinary = WINDOWS_INTEGRATION_TESTS if target else set()
    full = integration_listing(folder / "p2p-list.log", target, False, INTEGRATION_TESTS | ordinary)
    ignored = integration_listing(folder / "p2p-ignored-list.log", target, True, INTEGRATION_TESTS)
    selector = ("-p", "nacre-p2p", "--test", "integration")
    harness = "tests/integration.rs"
    if target:
        ordinary_log = folder / "p2p-ordinary.log"
        lines = selected_cargo_log(ordinary_log, target, selector, SERIAL_TEST, harness)
        named_test_result(ordinary_log, lines, full - ignored, ignored=ignored, filtered=0)
    lines = selected_cargo_log(log, target, selector, ("--ignored", *SERIAL_TEST), harness)
    named_test_result(log, lines, ignored, filtered=len(full - ignored))
    print(f"Verified {len(ignored)} named local integration passes")


def native_named_tests(folder, target):
    for phase, (package, harness, case) in NATIVE_NAMED_TESTS.items():
        log = folder / f"{phase}.log"
        features = ("--features", "fixture-verifier") if phase == "fixture-verifier" else ()
        selection = ("--test", harness) if harness else ("--lib",)
        name = case if harness else f"supervisor::windows::tests::{case}"
        lines = selected_cargo_log(log, target, ("-p", package, *features, *selection),
                                   (name, "--exact", *SERIAL_TEST),
                                   f"tests/{harness}.rs" if harness else "unittests src/lib.rs")
        named_test_result(log, lines, (name,))


def daemon_tests(folder, runner):
    require(runner in UNIX, f"Unix daemon evidence must name a Unix runner, observed {runner!r}")
    cases = DAEMON_TESTS + (MACOS_DAEMON_TESTS if runner in MACOS_RUNNERS else ())
    for case in set(MACOS_DAEMON_TESTS) - set(cases):
        require(not (folder / f"{case}.log").exists(), f"{case}: daemon test belongs on macOS")
    for case in cases:
        name = f"local::daemon::tests::{case}"
        log = folder / f"{case.split('::')[-1]}.log"
        lines = selected_cargo_log(log, None, ("-p", "nacre", "--bin", "nacre"),
                                   (name, "--exact", "--ignored", *SERIAL_TEST), "unittests src/main.rs")
        named_test_result(log, lines, (name,))
    print(f"Verified {len(cases)} named daemon passes for {runner}")


def python_tests(log):
    output = read_log(log)
    check_runtime_skips(output)
    summary = list(re.finditer(r"^Ran (\d+) tests? in [\d.]+s\s*\n", output, re.M))
    outcomes = re.findall(r"^(?:OK|FAILED)\b[^\n]*", output, re.M)
    require(len(summary) == 1 and outcomes == ["OK"] and
            re.match(r"OK(?:\n|$)", output[summary[0].end():]),
            f"{log.name}: expected a nonempty Python test run without skipped or failed cases")
    pattern = r"^[ \t]*(\w+ \([^\n]+?\))(?:\n[^\n]+?)? \.\.\. ([^\n]+)$"
    cases = re.findall(pattern, output[:summary[0].start()], re.M)
    count = int(summary[0][1])
    require(count > 0 and len(cases) == count and len({name for name, _ in cases}) == count
            and all(status == "ok" for _, status in cases)
            and not re.search(pattern, output[summary[0].end():], re.M),
            f"{log.name}: Python reported {count} tests, observed {len(cases)} verbose outcomes "
            f"with failures or skips {[(name, status) for name, status in cases if status != 'ok']}")
    print(f"Verified {count} Python test passes")


def bare_runtime(log, other=None):
    outputs = []
    for source in (log,) if other is None else (log, other):
        output = read_log(source)
        check_runtime_skips(output)
        require(not re.search(
            r"^\s*(?:(?:fail(?:ed|ure)?|fatal|skipped|uncaught)\b|(?:\w*error|exception):|npm (?:ERR!|error)\b)|"
            r"\bFAILED\b|"
            r"\b(?:bind failed|bind failure|failed to bind|EADDRINUSE|EACCES)\b",
            output, re.I | re.M), f"{source.name}: Bare runtime failed or skipped")
        lines = output.splitlines()
        require(lines and lines[-1] == BARE_RESULT and lines.count(BARE_RESULT) == 1,
                f"{source.name}: expected one terminal runtime floor success marker")
        require(len(lines) == 19, f"{source.name}: expected 19 runtime lines, observed {len(lines)}")
        outputs.append(output)
    require(len(outputs) == 1 or outputs[0] == outputs[1], "Bare runtime phase and output captures differ")
    print("Verified Bare runtime floor")


def sidecar_tests(log):
    output = read_log(log)
    check_runtime_skips(output)
    require(not re.search(r"^\s*(?:FAILED\b|npm (?:ERR!|error\b)|(?:\w*Error|error):|Uncaught\b)", output, re.M),
            f"{log.name}: sidecar test run failed")
    lines = Counter(output.splitlines())
    for marker, count in SIDECAR_MARKERS.items():
        actual = lines[marker]
        require(actual == count, f"{log.name}: sidecar marker {marker!r}: expected {count}, observed {actual}")
    print("Verified named Bare and Node sidecar test output")


def store_alias_outcomes(log, executed):
    require(executed.get(STORE_ALIAS_TEST) == "ok", f"{log.name}: missing passing store alias test")
    output = read_log(log)
    header = f"---- {STORE_ALIAS_TEST[-1]} stdout ----"
    sections = re.split(r"^(---- .+ stdout ----|successes:|test result: .*)$", output, flags=re.M)
    blocks = [sections[i + 1] for i in range(1, len(sections), 2) if sections[i] == header]
    require(len(blocks) == 1, f"{log.name}: expected one stdout section for {STORE_ALIAS_TEST[-1]}")
    for outcome in STORE_ALIAS_OUTCOMES:
        pattern = rf"^{re.escape(outcome)}(?:\(.*\))?$"
        count = len(re.findall(pattern, blocks[0], re.M))
        require(count == 1, f"{log.name}: expected one {outcome!r} outcome, observed {count}")


def sidecar_fixtures(log):
    output = read_log(log)
    check_runtime_skips(output)
    lines = output.splitlines()
    require(lines.count("Bare sidecar fixture tests passed") == 1
            and lines.count("win_bare_file_identity lstat dev=bigint ino=bigint fstat dev=bigint ino=bigint") == 1
            and lines.count("win_bare_file_identity path matches handle expected=true observed=true") == 1
            and lines[-1] == "Bare sidecar fixture tests passed"
            and not re.search(r"^\s*(?:Uncaught\b|FAILED\b|\w*Error:)", output, re.I | re.M),
            f"{log.name}: missing clean Bare fixture suite completion and exact Windows file identities")


def sidecar_loader(folder, target):
    arch = "x64" if target.startswith("x86_64") else "arm64"

    def image_path(value):
        require(isinstance(value, str) and value, f"invalid loader image path: {value!r}")
        return PureWindowsPath(value.removeprefix("\\\\?\\"))

    for runtime in ("Bare", "Node"):
        stem = f"{runtime.lower()}-loader"
        log = folder / f"{stem}-output.log"
        output = read_log(log)
        check_runtime_skips(output)
        require(not read_log(folder / f"{stem}-error.log").strip()
                and not re.search(r"^\s*(?:Uncaught\b|FAILED\b|\w*Error:)", output, re.I | re.M),
                f"{stem}: runtime reported a loader error")
        reports = [json.loads(line) for line in output.splitlines() if line.startswith("{")]
        require(len(reports) == 1, f"{log.name}: expected one process report, observed {len(reports)}")
        report = reports[0]
        evidence = load(folder / f"{stem}.json")
        require(isinstance(report, dict) and isinstance(evidence, dict),
                f"{stem}: expected JSON process and image records")
        require(report["runtime"] == evidence["runtime"] == runtime and report["arch"] == arch
                and type(report["pid"]) is int and report["pid"] > 0 and report["pid"] == evidence["pid"],
                f"{stem}: runtime identity or architecture differs")
        executable = image_path(report["executable"])
        listed = evidence["images"]
        require(isinstance(listed, list) and all(isinstance(row, dict) for row in listed)
                and isinstance(report["addons"], list), f"{stem}: invalid image or addon list")
        images = {image_path(row["path"]): row for row in listed}
        require(executable in images and len(images) == len(listed) == evidence.get("image_count"),
                f"{stem}: executable absent or image count differs from the process snapshot")
        for path, row in images.items():
            require(path.is_absolute(), f"{stem}: expected an absolute image path, observed {path}")
            require(row["machine"] == MACHINES[target],
                    f"{stem}: {path}: expected machine {MACHINES[target]:#06x}, observed {row['machine']!r}")
        if runtime == "Bare":
            require(executable.match(f"bare-runtime-win32-{arch}/bin/bare.exe")
                    and output.splitlines()[-1] == BARE_RESULT,
                    f"{stem}: missing the pinned Bare executable or terminal success marker")
        else:
            require(executable.name.lower() == "node.exe", f"{stem}: expected node.exe")

        extension = ".bare" if runtime == "Bare" else ".node"
        addons = {path for path in images if path.suffix.lower() == extension}
        missing = {expected for expected in addon_paths(arch, runtime)
                   if not any(path.match(f"node_modules/{expected}") for path in addons)}
        require(not missing and {image_path(path) for path in report["addons"]} <= addons,
                f"{stem}: missing loaded addon paths: {sorted(missing)}")
        audited = {executable} | {
            path for path in images
            if path.suffix.lower() in (".bare", ".node") or path.name.lower() == "bare.dll"
        }
        for path in sorted(audited):
            imports = images[path].get("imports")
            count = images[path].get("import_count")
            require(isinstance(imports, list) and type(count) is int and count > 0 and len(imports) == count,
                    f"{stem}: missing or incomplete resolved imports for {path}")
            slots = set()
            for entry in imports:
                require(isinstance(entry, list) and len(entry) == 5
                        and entry[0] in ("iat", "delay-export")
                        and all(isinstance(part, str) and part for part in entry[1:3])
                        and type(entry[3]) is int and entry[3] > 0 and image_path(entry[4]) in images,
                        f"{stem}: invalid resolved import for {path}: {entry!r}")
                slots.add((entry[0], entry[3]))
            require(len(slots) == count, f"{stem}: duplicate import slot for {path}")
        print(f"Verified {runtime} PID {report['pid']}: {len(images)} loaded images with runtime and addon import evidence")


def compare_tests(expected, actual):
    require(expected and actual, "empty Rust inventory")
    compare_test_indexes(test_index(expected), test_index(actual))


def test_index(rows):
    result = {tuple(row["id"]): row["ignored"] for row in rows}
    require(len(result) == len(rows), "duplicate Rust inventory")
    return result


def compare_test_indexes(wanted, got, label="Rust inventory"):
    require(wanted == got,
            f"{label} differs: missing {sorted(wanted.keys() - got.keys())}; "
            f"extra {sorted(got.keys() - wanted.keys())}; ignored status changed "
            f"{sorted(key for key in wanted.keys() & got.keys() if wanted[key] != got[key])}")


def platform_scope(runner, platform_tests):
    return {key: flag for group, rows in platform_tests.items() if runner in PLATFORM_RUNNERS[group]
            for key, flag in rows.items()}


def compare_platform_tests(reference, actual, runner, platform_tests):
    scope = platform_scope("ubuntu-24.04", platform_tests).keys() ^ platform_scope(runner, platform_tests).keys()
    compare_tests([row for row in reference if tuple(row["id"]) not in scope],
                  [row for row in actual if tuple(row["id"]) not in scope])


def check_platform_tests(rows, runner, platform_tests):
    known = set().union(*(rows.keys() for rows in platform_tests.values()))
    actual = {key: ignored for key, ignored in test_index(rows).items() if key in known}
    compare_test_indexes(platform_scope(runner, platform_tests), actual, "platform-specific Rust inventory")


def compare_owners(expected, actual):
    for binding in OWNER_BINDINGS:
        wanted = expected["data"]["registries"][binding]["operations"]
        got = actual["data"]["registries"][binding]["operations"]
        def index(rows):
            result = {row["name"]: row for row in rows}
            require(len(result) == len(rows) and result, f"{binding}: duplicate or empty owner inventory")
            return result
        w, g = index(wanted), index(got)
        require(w == g, f"{binding} owners differ: missing {sorted(w.keys() - g.keys())}; "
                f"extra {sorted(g.keys() - w.keys())}; changed {sorted(k for k in w.keys() & g.keys() if w[k] != g[k])}")
    require(expected == actual, "interface inventory metadata differs")


def revision_source(revision, source):
    try:
        return git("cat-file", "blob", f"{revision}:{source}")
    except subprocess.CalledProcessError as error:
        raise ReceiptError("missing_declarations", f"{source}: could not read revision {revision}") from error


def declared_owners(revision):
    """Return the operations every registry lists and the owners both platforms register (spec 13 §2)."""
    with tempfile.TemporaryDirectory() as temp:
        path = Path(temp) / PurePosixPath(INTERFACE_DECLARATIONS).name
        path.write_bytes(revision_source(revision, INTERFACE_DECLARATIONS))
        names = [row.name for row in runpy.run_path(str(path))["OPERATIONS"]]
    operations = frozenset(names)
    require(operations and len(operations) == len(names),
            f"{INTERFACE_DECLARATIONS}: duplicate or empty operations")
    routes = [line.split("\t", 1)[0]
              for line in revision_source(revision, PRODUCTION_ROUTES).decode("utf-8").splitlines()]
    registered = frozenset(routes)
    require(registered and len(registered) == len(routes) and registered <= operations,
            f"{PRODUCTION_ROUTES}: duplicate, empty or undeclared routes {sorted(registered - operations)}")
    return operations, registered


def receipt_owners(folder, declared):
    operations, registered = declared
    document = load(folder / "owners.json")
    require(isinstance(document, dict) and document.get("ok") is True,
            "owners.json: expected a successful interface inventory")
    registries = document["data"]["registries"]
    require(isinstance(registries, dict) and registries.keys() == set(OWNER_BINDINGS),
            "owners.json: expected CLI, HTTP and MCP registries")
    for binding in OWNER_BINDINGS:
        rows = registries[binding]["operations"]
        flags = {row["name"]: row["handler_registered"] for row in rows}
        require(len(flags) == len(rows) and all(isinstance(name, str) and name and type(flag) is bool
                                                for name, flag in flags.items()),
                f"owners.json: {binding}: duplicate operations or invalid owner flags")
        require(flags.keys() == operations,
                f"owners.json: {binding}: expected the {len(operations)} declared operations, observed "
                f"{len(flags)}: missing {sorted(operations - flags.keys())}; extra {sorted(flags.keys() - operations)}")
        enabled = {name for name, flag in flags.items() if flag}
        require(enabled == registered,
                f"owners.json: {binding} owners differ: missing {sorted(registered - enabled)}; "
                f"unexpected {sorted(enabled - registered)}")
    return document


def check_receipt_tests(folder, rows, native):
    executed = {tuple(row["id"]): row["status"] for row in rows}
    p2p = ("nacre-p2p", "test", "integration")
    expected = {name: "ignored" for name in INTEGRATION_TESTS}
    if native:
        expected.update(dict.fromkeys(WINDOWS_INTEGRATION_TESTS, "ok"))
    observed = {key[3]: status for key, status in executed.items() if key[:3] == p2p}
    compare_test_indexes(expected, observed, "workspace P2P outcomes")

    required = [("nacre", "test", "interface_inventory", "rust_registries_match_c07")]
    if not native:
        required.append(("nacre", "test", "fixture_driver", "shipping_binary_contains_no_fixture_controls"))
        required.extend(("nacre", "test", "interface", case) for case in (
            "discovered_cases_cover_enabled_operations_and_aliases",
            "private_terminal_driver_keeps_input_and_transcript_separate",
        ))
    for key in required:
        require(executed.get(key) == "ok", f"tests.log: expected a passing {key[-1]} in {key[2]}")
    if not native:
        discovery = "discovered_cases_cover_enabled_operations_and_aliases"
        output = read_log(folder / "tests.log")
        blocks = re.findall(rf"^---- {discovery} stdout ----\n(.*?)(?=^---- |^successes:|\Z)",
                            output, re.M | re.S)
        require(len(blocks) == 1, f"tests.log: expected one stdout section for {discovery}")
        lines = blocks[0].splitlines()
        for operation, cases in JOB_CASES.items():
            prefix = f"operation {operation}: "
            outcomes = [line.removeprefix(prefix) for line in lines if line.startswith(prefix)]
            wanted = ", ".join(f"{case} [passed]" for case in cases)
            require(outcomes == [wanted],
                    f"tests.log: {operation}: expected {wanted}, observed {outcomes}")


def load(path):
    def unique_fields(pairs):
        fields = {}
        for key, value in pairs:
            require(key not in fields, f"{path.name}: duplicate field {key!r}")
            fields[key] = value
        return fields

    return json.loads(path.read_text(encoding="utf-8-sig"), object_pairs_hook=unique_fields)


def exact_cells(observed, expected):
    counts = Counter(observed)
    require(counts == Counter(expected), f"matrix: missing {sorted(expected - counts.keys())}; "
            f"unexpected {sorted(counts.keys() - expected)}; duplicate {sorted(k for k, n in counts.items() if n > 1)}")


def check_fixture_receipt(folder, revision, target):
    source = folder / "fixtures.json"
    require(source.is_file(), "missing fixtures.json setup receipt")
    receipt = load(source)
    require(isinstance(receipt, dict) and receipt.get("revision") == revision and receipt.get("target") == target,
            "fixtures.json: expected fixture setup for this revision and target")
    owner, observer = (receipt.get(key, "") for key in ("owner_sid", "observer_sid"))
    require(all(isinstance(sid, str) and re.fullmatch(r"S-1-(?:\d+-)+\d+", sid) for sid in (owner, observer))
            and observer.startswith("S-1-5-21-") and owner != observer,
            "fixtures.json: expected distinct owner and standard observer SIDs")
    values = receipt.get("variables")
    require(isinstance(values, dict), "fixtures.json: expected verified variable paths")
    require(values.keys() == WINDOWS_FIXTURES,
            f"fixtures.json: missing {sorted(WINDOWS_FIXTURES - values.keys())}; "
            f"unexpected {sorted(values.keys() - WINDOWS_FIXTURES)}")
    lines = read_log(folder / "fixture-setup.log").splitlines()
    require(lines and lines[-1] == "Windows fixture checks passed"
            and lines.count("Windows fixture checks passed") == 1,
            "fixture-setup.log: expected one terminal fixture check record")
    paths = {}
    for key, path in values.items():
        require(isinstance(path, str) and re.match(r"^[A-Za-z]:[\\/]", path)
                and "\n" not in path and "\r" not in path and "\0" not in path,
                f"fixtures.json: expected a local path for {key}")
        require(lines.count(f"{key}={path}") == 1, f"fixture-setup.log: expected one record for {key}")
        paths[key] = PureWindowsPath(path)
    main, other, quota, fat = (paths["NACRE_TEST_" + key] for key in
                              ("FILE_ROOT", "FILE_OTHER_ROOT", "QUOTA_ROOT", "FILE_UNSUPPORTED_ROOT"))
    require(len({main.drive, other.drive, fat.drive}) == 3 and quota.drive == other.drive and quota != other,
            "fixtures.json: expected a separate NTFS quota disk and FAT32 disk")


def cold_evidence(log, revision, target):
    output = read_log(log)
    lines = output.splitlines()
    require(lines and lines[0] == f"revision={revision} target={target}",
            f"{log.name}: expected same revision and target")
    check_native_fixture_panics(output, log, reject_other_panics=True)
    check_rust_failures(output, log)
    if log.name in ("ledger-cold-power.log", "ledger-cold-power-evidence.log"):
        trials = {}
        for line in re.findall(r"^[ \t]*(LEDGER (?:ACK|CUT|VERIFIED)\b[^\n]*)", output, re.M):
            record = re.fullmatch(r"LEDGER (ACK|CUT|VERIFIED) ([a-z0-9-]+) (.+)", line)
            if not record:
                raise ReceiptError("invalid_cold_trial", f"{log.name}: invalid record {line!r}")
            kind, case, value = record.groups()
            trials.setdefault(case, []).append((kind, value))
        if not trials:
            raise ReceiptError("invalid_cold_trial", f"{log.name}: expected a ledger power-cut trial")
        for case, records in trials.items():
            observed = [kind for kind, _ in records]
            expected = ["ACK"] * observed.count("ACK") + ["CUT", "VERIFIED"]
            if observed != expected:
                raise ReceiptError("invalid_cold_trial",
                                   f"{log.name}: {case}: expected acknowledgement, cut and verification in order")
            cut, verified = (value for _, value in records[-2:])
            barrier = re.fullmatch(r"(Acknowledged|(?:Before|After)\([A-Za-z]+\)) [1-9]\d*", cut)
            acks = [value for _, value in records[:-2]]
            if not barrier or not all(re.fullmatch(r"[0-9]+", value) for value in (*acks, verified)):
                raise ReceiptError("invalid_cold_trial", f"{log.name}: {case}: invalid ledger power-cut record")
            acknowledged = max(map(int, acks), default=0)
            if (barrier[1] == "Acknowledged" and acknowledged == 0) or int(verified) < acknowledged:
                raise ReceiptError("invalid_cold_trial", f"{log.name}: {case}: missing or unverified acknowledgement")
    else:
        if log.name not in ("archive-cold-power.log", "archive-cold-power-evidence.log"):
            raise ReceiptError("invalid_cold_trial", f"{log.name}: expected a ledger or archive cold power receipt filename")
        trials = re.split(r"^[ \t]*ARCHIVE TRIAL\b", output, flags=re.M)
        records = re.compile(r"^[ \t]*(ARCHIVE (?:ACK|CUT|VERIFIED)\b[^\n]*)", re.M)
        if len(trials) == 1 or records.search(trials[0]):
            raise ReceiptError("invalid_cold_trial", f"{log.name}: expected an archive power-cut trial header before its records")
        for trial in trials[1:]:
            header, _, body = trial.partition("\n")
            match = re.fullmatch(r" (install|rollback) (ack|[1-9]\d*)", header)
            if not match:
                raise ReceiptError("invalid_cold_trial", f"{log.name}: invalid archive power-cut trial header:{header}")
            direction, step = match.groups()
            cut = "acknowledged target" if step == "ack" else rf"step {step} \([^\r\n]+\)"
            ack = "target" if step == "ack" else "source"
            expected = [r"ARCHIVE ACK source height=\d+"]
            if step == "ack":
                expected.append(r"ARCHIVE ACK target height=\d+")
            expected.extend((f"ARCHIVE CUT {cut}", f"ARCHIVE VERIFIED acknowledgement={ack}"))
            observed = records.findall(body)
            if len(observed) != len(expected) or not all(re.fullmatch(pattern, line)
                                                          for pattern, line in zip(expected, observed)):
                raise ReceiptError("invalid_cold_trial", f"{log.name}: missing matching prepare, cut or verification "
                                   f"in order for {direction} {step}")
    print(f"Checked cold power receipt {log.name}")


def cross_skipped(result):
    return result["kind"] == "cross" and result.get("steps") == dict.fromkeys(CROSS_STEPS, CROSS_SKIP)


def check_host_record(log, target):
    if not log.is_file():
        raise ReceiptError("missing_host_record", log.name)
    observed = [line for line in read_log(log).splitlines() if line.startswith("host:")]
    if observed != [f"host: {target}"]:
        raise ReceiptError("wrong_host", f"{log.name}: expected host: {target}, observed {observed}")


def check_checkout_records(folder, revision, *, required=True):
    for name in ("tree-before.log", "tree.log", "revision-before.log", "revision-after.log"):
        record = folder / name
        if not record.is_file():
            if required:
                raise ReceiptError("missing_local_record", name)
        elif name.startswith("tree"):
            if record.stat().st_size:
                raise ReceiptError("dirty_tree", f"{name} must be empty")
        elif record.read_bytes().replace(b"\r\n", b"\n") != f"{revision}\n".encode():
            raise ReceiptError("revision_changed", f"{name} must record {revision}")


def check_macos_receipt(folder, result, revision):
    host = folder / "host.log"
    if not host.is_file():
        raise ReceiptError("missing_host_record", "host.log")
    lines = read_log(host).splitlines()
    versions = [line.removeprefix("macOS ") for line in lines if line.startswith("macOS ")]
    if len(versions) != 1 or not MACOS_VERSION.fullmatch(versions[0]):
        raise ReceiptError("invalid_macos_host", "host.log must record one macOS version")
    version = versions[0]
    local_markers = lines.count("Local macOS run")
    if not local_markers and "origin" not in result and "os_version" not in result:
        if not version.startswith("15."):
            raise ReceiptError("invalid_macos_host", f"host.log: expected macOS 15, observed {version}")
        check_checkout_records(folder, revision, required=False)
        return
    if local_markers != 1 or result.get("origin") != "local" or result.get("os_version") != version:
        raise ReceiptError("invalid_macos_origin", "result.json and host.log must agree on local origin and OS version")
    check_checkout_records(folder, revision)


def check_native_listing_provenance(folder, result, revision):
    kind, runner, target = (result[key] for key in ("kind", "runner", "target"))
    if (kind, runner) == ("unix", "macos-15"):
        check_macos_receipt(folder, result, revision)
    else:
        if "origin" in result or "os_version" in result:
            raise ReceiptError("invalid_macos_origin", "local macOS provenance requires a macOS Unix receipt")
        check_checkout_records(folder, revision, required=kind == "native")
    check_host_record(folder / ("rust-setup.log" if kind == "native" else "host.log"), target)


def check_phase_log(log, step, *, completion):
    lines = read_log(log).splitlines()
    failure = re.compile(r"^\s*(?:error(?:\[[^\]]+\])?:|fatal:|open\b.*\bgate\b|blocked by\b|"
                         r".+ exited [1-9]\d*\s*$|test result: FAILED\b)", re.I)
    if any(failure.match(line) for line in lines):
        raise ReceiptError("failed_phase_log", f"{log.name}: contains a failure diagnostic")
    if completion:
        expected = PHASE_COMPLETION + step
        if lines[-1:] != [expected] or sum(line.startswith(PHASE_COMPLETION) for line in lines) != 1:
            raise ReceiptError("missing_phase_completion", f"{log.name}: expected one terminal completion record")


def check_archived_helpers(folder, revision):
    for source in ("ci/verify-windows.py", "ci/tests/audit-sidecar-loader.py", "ci/windows.ps1",
                   "ci/windows-fixtures.ps1", "tools/windows/fixtures/suites.psd1"):
        name = Path(source).name
        archive = folder / "audit-helpers" / name
        if not archive.is_file():
            raise ReceiptError("missing_archived_helper", f"missing archived loader helper {name}")
        try:
            expected = git("cat-file", "blob", f"{revision}:{source}")
        except subprocess.CalledProcessError as error:
            raise ReceiptError("missing_reviewed_helper", f"{source}: could not read revision {revision}") from error
        if archive.read_bytes() != expected:
            raise ReceiptError("wrong_archived_helper", f"audit-helpers/{name}: differs from revision {revision}")


def check_receipt(folder, result, revision, steps, *, allow_cross_skip=False):
    require(result["revision"] == revision, f"SHA expected {revision}, observed {result['revision']}")
    native = result["kind"] == "native"
    if native:
        for name in ("tests", *FOCUSED_NATIVE, *NATIVE_NAMED_TESTS, "p2p-ordinary", "p2p-integration"):
            log = folder / f"{name}.log"
            if log.is_file():
                check_native_fixture_panics(read_log(log), log)
    status = result["steps"]
    require(isinstance(status, dict), "expected phase statuses")
    skipped = allow_cross_skip and cross_skipped(result)
    problems = []
    if status.keys() != set(steps):
        problems.append(f"phases: missing {sorted(set(steps) - status.keys())}; "
                        f"unexpected {sorted(status.keys() - set(steps))}")
    if not skipped:
        problems.extend(f"{step} = {status[step]} (see {step}.log)" for step in steps
                        if step in status and (type(status[step]) is not int or status[step] != 0))
    require(not problems, "; ".join(problems))
    for step in steps:
        log = folder / f"{step}.log"
        require(log.is_file(), f"missing {log.name}")
        if skipped:
            require(read_log(log).splitlines()[:1] == [CROSS_SKIP],
                    f"{log.name}: expected {CROSS_SKIP!r} record")
        elif step in PHASE_COMPLETIONS[result["kind"]] or step in ("objects", "build", "randomx-dll"):
            check_phase_log(log, step, completion=step in PHASE_COMPLETIONS[result["kind"]])

    identity = {key: result[key] for key in ("kind", "runner", "target", "revision")}
    inputs = read_log(folder / "inputs.log")
    keys = ("revision", "runner", "target")
    wanted_fields = Counter((key, identity[key]) for key in keys)
    fields = Counter((key, value) for key, separator, value in
                     (token.partition("=") for token in inputs.split()) if separator and key in keys)
    require(fields == wanted_fields,
            f"inputs.log: expected {dict(wanted_fields.elements())}; observed {list(fields.elements())}")

    suite = ET.parse(folder / "junit.xml").getroot()
    properties = Counter((item.get("name"), item.get("value"))
                         for item in suite.findall("properties/property"))
    require(properties == Counter(identity.items()),
            f"junit.xml: expected properties {identity}, observed {list(properties.elements())}")
    cases = suite.findall("testcase")
    skipped_count = len(steps) if skipped else 0
    expected_case = [("skipped", {"message": CROSS_SKIP})] if skipped else []
    require(suite.tag == "testsuite" and suite.get("name") == "nacre-ci"
            and suite.get("tests") == str(len(steps)) and suite.get("failures") == "0"
            and suite.get("errors", "0") == "0" and suite.get("skipped", "0") == str(skipped_count)
            and Counter(case.get("name") for case in cases) == Counter(steps)
            and all([(element.tag, element.attrib) for element in case] == expected_case for case in cases),
            "junit.xml: phase outcomes differ from result.json")

    if result["kind"] != "cross":
        check_native_listing_provenance(folder, result, revision)
    elif "origin" in result or "os_version" in result:
        raise ReceiptError("invalid_macos_origin", "local macOS provenance requires a macOS Unix receipt")
    if skipped:
        return
    if result["kind"] == "cross":
        object_evidence(folder / "objects.log", identity["target"])
        check_aws_lc_receipt(folder, "setup.log")
        return
    if native:
        check_fixture_receipt(folder, revision, identity["target"])
        check_aws_lc_receipt(folder, "toolchain.log")
        for phase, image in (("build", "nacre.exe"), ("randomx-dll", "nacre_randomx.dll")):
            log = folder / f"{phase}.log"
            prefix = f"{image}: COFF machine "
            machines = [line.removeprefix(prefix) for line in read_log(log).splitlines()
                        if line.startswith(prefix)]
            expected_machine = f"0x{MACHINES[identity['target']]:04X}"
            require(machines == [expected_machine],
                    f"{log.name}: {image}: expected COFF machine {expected_machine}, observed {machines}")
        bare_runtime(folder / "bare-runtime.log", folder / "bare-runtime-output.log")
        require(read_log(folder / "fixture-cleanup.log").splitlines() ==
                ["Windows fixtures removed and cleanup verified"], "fixture-cleanup.log: missing verified cleanup")
        for gate in ("ledger", "archive"):
            cold_evidence(folder / f"{gate}-cold-power-evidence.log", revision, identity["target"])
        sidecar_fixtures(folder / "sidecar-fixtures-output.log")
        sidecar_machine_evidence(folder / "sidecar-machines.log", identity["target"])
        sidecar_loader(folder, identity["target"])
        check_archived_helpers(folder, revision)
        python_log = folder / "python-output.log"
        require(read_log(python_log) == read_log(folder / "python-tests.log"),
                "Python phase and output captures differ")
        python_tests(python_log)
        p2p_log = folder / "p2p-integration.log"
        p2p_output = read_log(folder / "integration-output.log")
        check_runtime_skips(p2p_output)
        require(read_log(p2p_log) == p2p_output,
                "P2P integration phase and output captures differ")
        integration(p2p_log, identity["target"])
        native_named_tests(folder, identity["target"])
        for name in ("sidecar-output.log", "sidecar-tests.log"):
            sidecar_tests(folder / name)

    expected = rust_results(folder, native=native, target=identity["target"])
    if native:
        store_alias_outcomes(folder / "tests.log", expected)
    rows = load(folder / "tests.json")
    require(isinstance(rows, list) and rows, "tests.json: expected a nonempty Rust inventory")
    actual = {}
    for row in rows:
        require(isinstance(row, dict), f"tests.json: invalid test row {row!r}")
        key = row.get("id")
        require(isinstance(key, list) and len(key) == 4 and all(isinstance(part, str) and part for part in key),
                f"tests.json: invalid test ID {key!r}")
        key = tuple(key)
        ignored = row.get("ignored")
        require(type(ignored) is bool, f"tests.json: invalid ignored flag for {key}")
        wanted = "ignored" if ignored else "ok"
        require(row.get("status") == wanted,
                f"tests.json: {key}: expected {wanted}, observed {row.get('status', 'absent')!r}")
        require(key not in actual, f"tests.json: duplicate test {key}")
        actual[key] = wanted
    require(expected == actual,
            f"tests.json differs from Cargo evidence: missing {sorted(expected.keys() - actual.keys())}; "
            f"extra {sorted(actual.keys() - expected.keys())}; status changed "
            f"{sorted(key for key in expected.keys() & actual.keys() if expected[key] != actual[key])}")
    return rows


def verify_results(directory, unix_directory, revision, *, allow_cross_skips=(), external_cells=()):
    external = set(external_cells)
    require(len(external) == len(external_cells), "matrix: duplicate external cells")
    require(external <= MACOS_CELLS, f"matrix: unsupported external cells {sorted(external - MACOS_CELLS)}")
    errors = []

    def check(label, operation, *args, **kwargs):
        try:
            return operation(*args, **kwargs)
        except (OSError, ValueError, KeyError, TypeError, ET.ParseError) as error:
            errors.append(f"{label}: {error}")

    def read_result(source):
        result = load(source)
        require(isinstance(result, dict), "expected a receipt object")
        keys = ("kind", "runner", "target", "revision")
        require(all(isinstance(result.get(key), str) and result[key] for key in keys),
                "expected kind, runner, target and revision strings")
        return (result["kind"], result["runner"], result["target"]), source.parent, result

    def scan(path):
        found = []
        for source in sorted(path.rglob("result.json")):
            entry = check(str(source), read_result, source)
            if entry is not None:
                found.append(entry)
        return found

    def read_platform_tests():
        require(HOST_PLATFORM_TESTS.is_file(),
                "missing ci/tests/host-platform-tests.json; collect the five native listing pairs for the platform test inventory")
        document = load(HOST_PLATFORM_TESTS)
        require(isinstance(document, dict) and document.keys() <= PLATFORM_RUNNERS.keys(),
                "expected platform inventory groups")
        return {group: test_index(rows) for group, rows in document.items()}

    discovered = scan(directory)
    unix = scan(unix_directory) if unix_directory else [row for row in discovered if row[0][0] == "unix"]
    conflicts = external.intersection(cell for cell, _, _ in discovered + unix)
    for kind, runner, target in sorted(external - conflicts):
        print(json.dumps(dict(kind=kind, runner=runner, target=target, revision=revision, status="external")))
    if unix_directory:
        require(all(cell[0] != "unix" for cell, _, _ in discovered),
                f"{directory}: Unix receipts belong under --unix-results when using split roots")
        require(all(cell[0] == "unix" for cell, _, _ in unix),
                f"{unix_directory}: --unix-results must contain only Unix receipts")
        windows = discovered
    else:
        windows = [row for row in discovered if row[0][0] != "unix"]
    require(not conflicts, f"matrix: external cell conflicts with supplied receipts {sorted(conflicts)}")
    check("Windows", exact_cells, [row[0] for row in windows], CELLS - external)
    check("Unix", exact_cells, [row[0] for row in unix], UNIX_CELLS - external)
    expected_steps = {"native": NATIVE_STEPS, "cross": CROSS_STEPS, "unix": UNIX_STEPS}
    platform_tests = check("Platform inventory", read_platform_tests)
    declared = check("Interface declarations", declared_owners, revision)
    inventories = {}
    owners = {}
    cross_skip_count = 0

    for cell, folder, result in windows + unix:
        label = " / ".join(cell)
        print(label, result["revision"], result.get("steps"))
        if cell not in CELLS and cell not in UNIX_CELLS:
            continue
        allow_skip = cell[0] == "cross" and cell[1] in allow_cross_skips
        if allow_skip and cross_skipped(result):
            cross_skip_count += 1
        rows = check(label, check_receipt, folder, result, revision, expected_steps[cell[0]],
                     allow_cross_skip=allow_skip)
        if rows is None:
            continue
        inventories[folder] = rows
        native = cell[0] == "native"
        check(label, check_receipt_tests, folder, rows, native)
        if platform_tests is not None:
            check(label, check_platform_tests, rows, cell[1], platform_tests)
        document = check(label, receipt_owners, folder, declared) if declared is not None else None
        if document is not None:
            owners[folder] = document

    # Keep Linux-to-Linux parity, including the live cgroup cases.
    linux = next((folder for (_, runner, _), folder, _ in unix if runner == "ubuntu-24.04"), None)
    if linux:
        for cell, folder, _ in [row for row in windows + unix if row[0][0] != "cross" and row[1] != linux]:
            label = " / ".join(cell)
            if platform_tests is not None and linux in inventories and folder in inventories:
                check(label, compare_platform_tests, inventories[linux], inventories[folder], cell[1], platform_tests)
            if linux in owners and folder in owners:
                check(label, compare_owners, owners[linux], owners[folder])
    if errors:
        raise ReceiptError("invalid_receipts", "\n".join(errors))
    for (kind, runner, target), _, result in unix:
        if result.get("origin") == "local":
            print(json.dumps(dict(kind=kind, runner=runner, target=target, revision=revision, status="verified",
                                  origin="local", os_version=result["os_version"])))
    counts = Counter(cell[0] for cell, _, _ in windows + unix)
    print(f"Verified {counts['native']} native, {counts['cross']} cross ({cross_skip_count} skipped), "
          f"and {counts['unix']} Unix receipts. {len(external)} external.")


def junit(directory):
    result = load(directory / "result.json")
    properties = {key: result[key] for key in ("kind", "runner", "target", "revision")}
    suite = ET.Element("testsuite", name="nacre-ci")
    tags = ET.SubElement(suite, "properties")
    for key, value in properties.items():
        ET.SubElement(tags, "property", name=key, value=value)
    failures = 0
    skipped = cross_skipped(result)
    for name, status in result["steps"].items():
        case = ET.SubElement(suite, "testcase", name=name)
        if skipped:
            ET.SubElement(case, "skipped", message=CROSS_SKIP)
        elif type(status) is not int or status != 0:
            ET.SubElement(case, "failure", message=f"{status}; see {name}.log")
            failures += 1
    suite.set("tests", str(len(result["steps"])))
    suite.set("failures", str(failures))
    if skipped:
        suite.set("skipped", str(len(CROSS_STEPS)))
    ET.ElementTree(suite).write(directory / "junit.xml", encoding="utf-8", xml_declaration=True)


def unix_suite(directory, runner, *, local_macos=False, revision=None):
    if sys.platform == "win32":
        raise ReceiptError("unavailable", "The Unix suite requires a Unix host")
    if local_macos and (sys.platform != "darwin" or os.uname().machine != "arm64"):
        raise ReceiptError("unavailable", "The local macOS cell requires an Apple Silicon Mac")
    head = git("rev-parse", "--verify", "HEAD").decode().strip()
    if local_macos and revision != head:
        raise ReceiptError("revision_changed", f"Expected HEAD {revision}, observed {head}")
    target = UNIX[runner]
    directory = directory / f"unix-{runner}-{target}"
    directory.mkdir(parents=True)
    steps = {}
    revision = head
    result = dict(kind="unix", runner=runner, target=target, revision=revision, steps=steps)
    (directory / "inputs.log").write_text(f"revision={revision} runner={runner} target={target}\n",
                                          encoding="utf-8")
    env = dict(os.environ, CARGO_TERM_COLOR="never", NACRE_TEST_ALLOW_BIND_SKIP="0")

    def run(name, args, data=None):
        destination = directory / f"{name}.log"
        with destination.open("wb") as log:
            if data is not None:
                status = subprocess.run(args, cwd=ROOT, env=env, stdout=data, stderr=log).returncode
            else:
                with subprocess.Popen(args, cwd=ROOT, env=env, stdout=subprocess.PIPE,
                                      stderr=subprocess.STDOUT) as child:
                    for line in child.stdout:
                        log.write(line)
                        # The Cargo artifact records belong in the download.
                        if not line.startswith(b"{"):
                            print(line.decode("utf-8", "replace"), end="", flush=True)
                    status = child.wait()
            if status == 0:
                marker = RUST_COMPLETION if name in RUST_CAPTURES else PHASE_COMPLETION
                log.write(f"{marker}{name}\n".encode())
        steps[name] = status
        write_json(directory / "result.json", result)

    with (directory / "host.log").open("wb") as log:
        for args in (["uname", "-smr"], ["rustc", "-vV"], ["cargo", "-V"], [sys.executable, "-V"]):
            output = subprocess.check_output(args, stderr=subprocess.STDOUT)
            log.write(output)
        if runner == "macos-15":
            release = subprocess.check_output(["sw_vers", "-productVersion"]).decode().strip()
            if not MACOS_VERSION.fullmatch(release):
                raise ReceiptError("invalid_macos_host", f"sw_vers reported an invalid macOS version: {release!r}")
            log.write(f"macOS {release}\n".encode())
            if local_macos:
                log.write(b"Local macOS run\n")
                result.update(origin="local", os_version=release)
            elif not release.startswith("15."):
                raise ReceiptError("invalid_macos_host", f"expected macOS 15, observed {release}")
        else:
            release = Path("/etc/os-release").read_text(encoding="utf-8")
            log.write(release.encode())
            require({"ID=ubuntu", 'VERSION_ID="24.04"'} <= set(release.splitlines()),
                    "expected Ubuntu 24.04; see host.log")
    check_host_record(directory / "host.log", target)
    rust_metadata(directory / "rust-doctests.json")
    for name in RUST_CAPTURES:
        run(name, cargo_command(name))
    run("rust-evidence", [sys.executable, "-B", __file__, "--rust-evidence", directory])
    binary = Path(env.get("CARGO_TARGET_DIR", ROOT / "target")) / "debug" / "nacre"
    if binary.is_file():
        with (directory / "owners.json").open("wb") as output:
            run("owners", [binary, "interface", "inventory", "--json"], data=output)
    else:
        (directory / "owners.log").write_text(f"Missing workspace binary: {binary}\n", encoding="utf-8")
        steps["owners"] = "missing workspace binary"
        write_json(directory / "result.json", result)
    junit(directory)
    require(all(status == 0 for status in steps.values()), f"Unix evidence: {steps}")


def sanitize(directory):
    # CI runs with checkout credentials removed. Mask credentials from any
    # inherited package mirror configuration before saving diagnostic logs.
    credentials = {
        value for key, value in os.environ.items()
        if re.search(r"TOKEN|PASSWORD|SECRET|API.?KEY|CREDENTIAL", key, re.I) and len(value) >= 8
    }
    for path in directory.rglob("*.log"):
        data = path.read_text(encoding="utf-8", errors="replace")
        for value in sorted(credentials, key=len, reverse=True):
            data = data.replace(value, "***")
        data = re.sub(r"(https?://)[^/@\s]+:[^/@\s]+@", r"\1***@", data)
        data = re.sub(
            r"([?&](?:access_token|token|signature|x-amz-(?:credential|security-token|signature))=)[^&\s]+",
            r"\1***", data, flags=re.I,
        )
        path.write_text(data, encoding="utf-8")


def check_compiler_env(environment):
    # aws-lc-sys promotes its own settings ahead of cc-rs's literal target
    # variables. CMake can select a different executable, generator or toolchain
    # through plain, build-kind and target-suffixed settings.
    override = re.compile(
        r"^(?:AWS_LC_SYS_(?:(?:HOST|TARGET)_)?"
        r"(?:CC|CXX|CFLAGS|CMAKE|USE_SYSTEM|EFFECTIVE_TARGET)(?:_|$)|"
        r"(?:(?:HOST|TARGET)_)?(?:CMAKE(?:_|$)|EMCMAKE(?:_|$)|EMMAKE(?:_|$)))",
        re.I,
    )
    inherited = sorted(key for key in environment if override.match(key))
    require(not inherited, f"inherited compiler settings are not allowed: {', '.join(inherited)}")


def check_aws_lc_settings(settings, compiler, label):
    def compiler_path(value):
        require(isinstance(value, str), f"{label}: missing compiler path")
        value = value.replace("\\", "/")
        return value.casefold() if re.match(r"^[A-Za-z]:/", value) else value

    expected = compiler_path(compiler)
    require(re.fullmatch(r"(?:[A-Za-z]:)?/.*/clang-cl(?:\.exe)?", expected),
            f"{label}: invalid selected clang-cl path {compiler!r}")
    require(settings.get("generator") == "Ninja",
            f"{label}: expected Ninja, observed {settings.get('generator')!r}")
    for language in ("c", "cxx") if "cxx" in settings else ("c",):
        observed = settings.get(language)
        require(compiler_path(observed) == expected,
                f"{label}: expected {language} compiler {compiler!r}, observed {observed!r}")


def aws_lc_cmake(build, compiler, output):
    builds = {}
    for cache in sorted(build.glob("aws-lc-sys-*/out/build/CMakeCache.txt")):
        generators = re.findall(r"^CMAKE_GENERATOR:[^=]+=(.+)$", read_log(cache), re.M)
        require(len(generators) == 1, f"{cache}: expected one CMake generator, observed {generators}")
        settings = {"generator": generators[0]}
        # A toolchain file can set the compiler without putting it in the
        # cache. CMake writes its resolved compiler to the language file.
        for language in ("C", "CXX"):
            configs = sorted(cache.parent.glob(f"CMakeFiles/*/CMake{language}Compiler.cmake"))
            if language == "CXX" and not configs:
                continue
            require(len(configs) == 1,
                    f"{cache}: expected one configured {language} compiler, observed {len(configs)}")
            paths = re.findall(rf'^set\(CMAKE_{language}_COMPILER "([^"]+)"\)$',
                               read_log(configs[0]), re.M)
            require(len(paths) == 1, f"{configs[0]}: expected one resolved compiler, observed {paths}")
            settings[language.lower()] = paths[0]
        check_aws_lc_settings(settings, compiler, cache)
        builds[cache.relative_to(build).as_posix()] = settings
    require(builds, f"{build}: missing AWS-LC CMake configuration")
    write_json(output, builds)


def check_aws_lc_receipt(folder, selection_log):
    selected = re.findall(r"^AWS-LC selected compiler: (.+)$", read_log(folder / selection_log), re.M)
    require(len(selected) == 1, f"{selection_log}: expected one selected AWS-LC compiler")
    builds = load(folder / "aws-lc-cmake.log")
    require(isinstance(builds, dict) and builds, "aws-lc-cmake.log: missing AWS-LC CMake settings")
    for cache, settings in builds.items():
        require(re.fullmatch(r"aws-lc-sys-[\da-f]+/out/build/CMakeCache\.txt", cache)
                and isinstance(settings, dict), f"aws-lc-cmake.log: invalid cache record {cache!r}")
        check_aws_lc_settings(settings, selected[0], cache)


def self_test():
    def reject(expected, operation, *args):
        try:
            operation(*args)
        except ValueError as error:
            require(expected in str(error), f"expected {expected!r}, observed {error}")
            print(f"refused as expected: {error}")
            return
        raise AssertionError(f"accepted negative fixture: {expected}")

    cell = sorted(CELLS)[0]
    exact_cells(list(CELLS), CELLS)
    reject("missing", exact_cells, list(CELLS - {cell}), CELLS)
    reject("duplicate", exact_cells, [*CELLS, cell], CELLS)
    tests = [
        {"id": ["nacre", "test", "interface", "registry::first"], "ignored": False},
        {"id": ["nacre", "test", "interface", "registry::second"], "ignored": False},
    ]
    compare_tests(tests, tests)
    reject("registry::second", compare_tests, tests, tests[:1])

    if HOST_PLATFORM_TESTS.is_file():
        groups = load(HOST_PLATFORM_TESTS)
    else:
        groups = {group: [{"id": ["nacre", "test", "interface", f"platform::{group}"], "ignored": False}]
                  for group in PLATFORM_RUNNERS}
    platform_tests = {group: test_index(rows) for group, rows in groups.items()}
    def scoped_rows(runner):
        return tests + [row for group, rows in groups.items() if runner in PLATFORM_RUNNERS[group]
                        for row in rows]

    linux_rows = scoped_rows("ubuntu-24.04")
    for runner in (*UNIX, *NATIVE):
        rows = scoped_rows(runner)
        check_platform_tests(rows, runner, platform_tests)
        compare_platform_tests(linux_rows, rows, runner, platform_tests)
    for group, runners in (
        ("linux", ("ubuntu-24.04", "ubuntu-24.04-arm")),
        ("unix", UNIX),
        ("windows", NATIVE),
    ):
        for runner in runners:
            rows = scoped_rows(runner)
            missing = groups[group][0]
            reject(missing["id"][-1], check_platform_tests,
                   [row for row in rows if row != missing], runner, platform_tests)

    check_compiler_env({"CC": "cc"})
    for key in ("AWS_LC_SYS_CC", "AWS_LC_SYS_HOST_CXX_x86_64_pc_windows_msvc",
                "AWS_LC_SYS_TARGET_CC_aarch64_pc_windows_msvc", "CMAKE_TOOLCHAIN_FILE",
                "CMAKE_TOOLCHAIN_FILE_x86_64-pc-windows-msvc", "TARGET_CMAKE_GENERATOR",
                "AWS_LC_SYS_CMAKE_TOOLCHAIN_FILE", "AWS_LC_SYS_CMAKE_TOOLCHAIN_FILE_aarch64_pc_windows_msvc",
                "AWS_LC_SYS_CMAKE_BUILDER", "AWS_LC_SYS_CMAKE_GENERATOR", "AWS_LC_SYS_CMAKE"):
        reject(key, check_compiler_env, {key: "inherited"})

    def owners(names):
        return {"data": {"registries": {
            binding: {"operations": [{"name": name, "handler_registered": True} for name in names]}
            for binding in ("cli", "http", "mcp")
        }}}

    compare_owners(owners(["node", "store"]), owners(["node", "store"]))
    reject("missing ['store']", compare_owners, owners(["node", "store"]), owners(["node"]))
    raw = b"first\nsecond\n"
    blob = hashlib.sha1(f"blob {len(raw)}\0".encode() + raw).hexdigest()
    compare_blob("fixture.json", raw, blob, "sha1")
    reject("Git blob expected", compare_blob, "fixture.json", raw.replace(b"\n", b"\r\n"), blob, "sha1")
    with tempfile.TemporaryDirectory() as temp:
        folder = Path(temp)
        path = folder / "probe.obj"
        path.write_bytes(struct.pack("<HH16x", 0xAA64, 1))
        check_machine(path, "aarch64-pc-windows-msvc")
        reject("expected COFF machine 0x8664, observed 0xAA64", check_machine, path, "x86_64-pc-windows-msvc")
        log = folder / "integration.log"
        names = sorted(INTEGRATION_TESTS)
        harness = "     Running tests/integration.rs (target/debug/deps/integration-123)\n\n"
        for listing in ("p2p-list.log", "p2p-ignored-list.log"):
            (folder / listing).write_text(harness + "".join(f"{name}: test\n" for name in names) +
                                         f"{len(names)} tests, 0 benchmarks\n", encoding="utf-8")
        for observed in (names[1:], names, names + names[:1], ["local_publish_deliver", *names[1:]]):
            output = (harness + f"running {len(observed)} tests\n"
                      + "".join(f"test {name} ... ok\n" for name in observed)
                      + f"test result: ok. {len(observed)} passed; 0 failed; 0 ignored; "
                      + "0 measured; 0 filtered out; finished in 0.00s\n")
            log.write_text(output, encoding="utf-8")
            if observed == names:
                integration(log)
                log.write_text(output + "error: unexpected trailing failure\n", encoding="utf-8")
                reject("Cargo error diagnostic", integration, log)
            else:
                reject("named test outcomes", integration, log)
        log.write_text(output + "Socket bind unavailable in this sandbox: fixture\n", encoding="utf-8")
        reject("runtime skip", integration, log)
        log.write_text(output, encoding="utf-8")
        reject("expected Cargo command", integration, log, next(iter(MACHINES)))
        reject("runtime skip", check_runtime_skips, "  skipped: no writable cgroup v1")
        for thread in FIXTURE_UNWRAPS:
            path, sites = fixture_unwrap_sites(thread)
            (line, column), (variable, _, _) = next(iter(sites.items()))
            header = f"thread '{thread}' panicked at {path}:{line}:{column}:\n"
            reject(f"missing Windows fixture {variable}", check_native_fixture_panics,
                   header + "called `Option::unwrap()` on a `None` value", log)
            reject("unexpected Windows crash child panic", check_native_fixture_panics,
                   header + "unrelated panic", log)
        sidecar = "".join(f"{marker}\n" * count for marker, count in SIDECAR_MARKERS.items())
        log.write_text(sidecar, encoding="utf-8")
        sidecar_tests(log)
        log.write_text(sidecar.replace("for both constructors", "for one constructor"), encoding="utf-8")
        reject("both constructors", sidecar_tests, log)
        for target, word in MACHINES.items():
            lines = [f"{owner}/library.lib: 1 COFF header(s), machine 0x{word:04X}\n"
                     for owner in sorted(OBJECT_OWNERS)]
            log.write_text("".join(lines), encoding="utf-8")
            object_evidence(log, target)
            log.write_text("".join(lines[1:]), encoding="utf-8")
            reject("missing native objects", object_evidence, log, target)

        runner, target = next(iter(UNIX.items()))
        result = dict(kind="unix", runner=runner, target=target, revision=blob,
                      steps=dict.fromkeys(UNIX_STEPS, 0))
        write_json(folder / "result.json", result)
        junit(folder)
        inputs = folder / "inputs.log"
        header = f"revision={blob} runner={runner} target={target}\n"
        inputs.write_text(header, encoding="utf-8")
        for step in UNIX_STEPS:
            (folder / f"{step}.log").touch()
        for step in PHASE_COMPLETIONS["unix"]:
            (folder / f"{step}.log").write_text(f"{PHASE_COMPLETION}{step}\n", encoding="utf-8")
        (folder / "host.log").write_text(f"host: {target}\n", encoding="utf-8")
        artifact = json.dumps(dict(reason="compiler-artifact", package_id="nacre@0.0.1",
                                   target=dict(kind=["test"], name="interface"),
                                   profile=dict(test=True), executable="interface"))
        harness = ('{"reason":"build-finished","success":true}\n'
                   f"{artifact}\n     Running tests/interface.rs (interface)\n")
        def capture(mode, text):
            (folder / f"{mode}.log").write_text(text + RUST_COMPLETION + mode + "\n", encoding="utf-8")

        write_json(folder / "rust-doctests.json", [])
        list_summary = "1 test, 0 benchmarks\n"
        capture("test-list", harness + "first: test\n" + list_summary)
        capture("ignored-list", harness + "0 tests, 0 benchmarks\n")
        final = "0 measured; 0 filtered out; finished in 0.00s\n"
        capture("tests", harness + "test first ... ok\ntest result: ok. 1 passed; 0 failed; 0 ignored; " + final)
        rust_evidence(folder)
        args = (folder, result, blob, UNIX_STEPS)
        check_receipt(*args)
        inputs.write_text(header + f"runner={runner}\n", encoding="utf-8")
        reject("inputs.log", check_receipt, *args)
        inputs.write_text(header, encoding="utf-8")
        capture("test-list", harness + "first: test\nsecond: test\n2 tests, 0 benchmarks\n")
        reject("second", check_receipt, *args)
        capture("test-list", harness + "first: test\n" + list_summary)
        capture("tests", harness + "test first ... ignored\ntest result: ok. 0 passed; 0 failed; 1 ignored; " + final)
        reject("unexpected Rust test results", check_receipt, *args)
        (folder / "result.json").write_text('{"runner": "other", "runner": "ubuntu-24.04"}', encoding="utf-8")
        reject("duplicate field 'runner'", load, folder / "result.json")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--results", type=Path)
    mode.add_argument("--raw-pins", action="store_true")
    mode.add_argument("--tokenizer-inputs", type=Path, help="tokenizer 0 directory to verify (with --fetch, download missing files)")
    mode.add_argument("--machine", type=Path)
    mode.add_argument("--objects", type=Path)
    mode.add_argument("--overlay", type=Path)
    mode.add_argument("--rust-evidence", type=Path)
    mode.add_argument("--rust-metadata", type=Path)
    mode.add_argument("--capture-cargo", choices=(*RUST_CAPTURES, *FOCUSED_NATIVE))
    mode.add_argument("--cold-evidence", type=Path)
    mode.add_argument("--sidecar-fixtures", type=Path)
    mode.add_argument("--integration", type=Path)
    mode.add_argument("--daemon-tests", type=Path)
    mode.add_argument("--python-tests", type=Path)
    mode.add_argument("--bare-runtime", type=Path)
    mode.add_argument("--sidecar-tests", type=Path)
    mode.add_argument("--sidecar-machines", type=Path)
    mode.add_argument("--sidecar-loader", type=Path)
    mode.add_argument("--junit", type=Path)
    mode.add_argument("--unix-suite", type=Path)
    mode.add_argument("--sanitize", type=Path)
    mode.add_argument("--check-compiler-env", action="store_true")
    mode.add_argument("--aws-lc-cmake", type=Path)
    mode.add_argument("--self-test", action="store_true")
    parser.add_argument("--unix-results", type=Path)
    parser.add_argument("--allow-cross-skip", action="append", default=[], choices=CROSS_RUNNERS,
                        help="accept missing SDK skip receipts for this unconfigured GitHub-hosted cross runner")
    parser.add_argument("--external-cell", action="append", default=[],
                        choices=sorted(":".join(cell) for cell in MACOS_CELLS),
                        help="declare a macOS cell provided outside the supplied results (repeatable)")
    parser.add_argument("--local-macos", action="store_true",
                        help="collect the macOS Unix suite on a local Apple Silicon Mac")
    parser.add_argument("--revision")
    parser.add_argument("--runner", choices=UNIX)
    parser.add_argument("--target", choices=MACHINES)
    parser.add_argument("--readobj")
    parser.add_argument("--ar")
    parser.add_argument("--compiler")
    parser.add_argument("--output", type=Path)
    parser.add_argument("--phase-log", type=Path)
    parser.add_argument("--require-store-aliases", action="store_true")
    parser.add_argument("--partial", action="store_true")
    parser.add_argument("--fetch", action="store_true")
    parser.add_argument("--include", type=Path, action="append", default=[])
    args = parser.parse_args()
    if (args.machine or args.objects or args.sidecar_machines or args.sidecar_loader) and not args.target:
        parser.error("--target is required for machine and object checks")
    if args.objects and not args.readobj:
        parser.error("--readobj is required with --objects")
    if args.aws_lc_cmake and not (args.compiler and args.output):
        parser.error("--compiler and --output are required with --aws-lc-cmake")
    if args.overlay and not args.include:
        parser.error("at least one --include is required with --overlay")
    if (args.unix_suite or args.daemon_tests) and not args.runner:
        parser.error("--runner is required with --unix-suite or --daemon-tests")
    if args.daemon_tests and args.target:
        parser.error("--daemon-tests requires a Unix runner")
    if args.require_store_aliases and not args.rust_evidence:
        parser.error("--require-store-aliases requires --rust-evidence")
    if args.capture_cargo in FOCUSED_NATIVE and not args.target:
        parser.error("--target is required for a focused native capture")
    if args.cold_evidence and not (args.revision and args.target):
        parser.error("--revision and --target are required with --cold-evidence")
    if args.allow_cross_skip and not args.results:
        parser.error("--allow-cross-skip requires --results")
    if args.external_cell and not args.results:
        parser.error("--external-cell requires --results")
    if args.local_macos and not (args.unix_suite and args.runner == "macos-15"):
        parser.error("--local-macos requires --unix-suite and --runner macos-15")
    if args.local_macos and not args.revision:
        parser.error("--local-macos requires --revision from the initial checkout check")
    try:
        if args.results:
            revision = args.revision or git("rev-parse", "HEAD").decode().strip()
            external_cells = [tuple(cell.split(":")) for cell in args.external_cell]
            verify_results(args.results, args.unix_results, revision, allow_cross_skips=args.allow_cross_skip,
                           external_cells=external_cells)
        elif args.raw_pins:
            raw_pins()
        elif args.tokenizer_inputs:
            stage_tokenizer(args.tokenizer_inputs, args.fetch)
        elif args.machine:
            check_machine(args.machine, args.target)
        elif args.objects:
            ar = args.ar or str(Path(args.readobj).with_name("llvm-ar"))
            cross_objects(args.objects, args.target, args.readobj, ar, args.partial)
        elif args.overlay:
            vfs_overlay(args.overlay, args.include)
        elif args.rust_evidence:
            rust_evidence(args.rust_evidence, need_store_aliases=args.require_store_aliases, target=args.target)
        elif args.rust_metadata:
            rust_metadata(args.rust_metadata)
        elif args.capture_cargo:
            command = cargo_command(args.capture_cargo, args.target)
            if args.capture_cargo in FOCUSED_NATIVE:
                print(subprocess.list2cmdline(command), flush=True)
            status = subprocess.call(command, cwd=ROOT, stderr=subprocess.STDOUT)
            if status == 0:
                print(RUST_COMPLETION + args.capture_cargo, flush=True)
            sys.exit(status)
        elif args.cold_evidence:
            cold_evidence(args.cold_evidence, args.revision, args.target)
        elif args.sidecar_fixtures:
            sidecar_fixtures(args.sidecar_fixtures)
        elif args.integration:
            integration(args.integration, args.target)
        elif args.daemon_tests:
            daemon_tests(args.daemon_tests, args.runner)
        elif args.python_tests:
            python_tests(args.python_tests)
        elif args.bare_runtime:
            bare_runtime(args.bare_runtime, args.phase_log)
        elif args.sidecar_tests:
            sidecar_tests(args.sidecar_tests)
        elif args.sidecar_machines:
            sidecar_machines(args.sidecar_machines, args.target)
        elif args.sidecar_loader:
            sidecar_loader(args.sidecar_loader, args.target)
        elif args.junit:
            junit(args.junit)
        elif args.unix_suite:
            unix_suite(args.unix_suite, args.runner, local_macos=args.local_macos, revision=args.revision)
        elif args.sanitize:
            sanitize(args.sanitize)
        elif args.check_compiler_env:
            check_compiler_env(os.environ)
        elif args.aws_lc_cmake:
            aws_lc_cmake(args.aws_lc_cmake, args.compiler, args.output)
        else:
            self_test()
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
        prefix = "Windows receipt contract: " if args.results else ""
        parser.exit(1, f"{prefix}{error}\n")


if __name__ == "__main__":
    main()
