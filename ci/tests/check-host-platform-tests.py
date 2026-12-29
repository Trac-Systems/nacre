#!/usr/bin/env python3
"""Compare five native listing pairs with the checked platform test inventory.

With --windows-listing on ARM macOS, list the locked workspace and emit harness IR
for nacre-host, nacre-randomx and nacre-store on both Linux and Windows
architectures. Project the other platform scopes from the native listing and
explicit Rust cfgs. Supply native Windows registrations for nacre-p2p, whose
native dependencies are outside this cross-build. This mode is diagnostic.
"""

import argparse
from collections import Counter
import difflib
import json
import os
from pathlib import Path
import re
import runpy
import shlex
import subprocess
import sys
import tempfile

from platform_test_sources import project_rows, source_tests

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
VERIFY = runpy.run_path(str(ROOT / "ci/verify-windows.py"))
IR = runpy.run_path(str(HERE / "cross-platform-test-listings.py"))
LISTINGS = runpy.run_path(str(HERE / "generate-host-platform-tests.py"))
RENDER = LISTINGS["render_inventory"]
IR_PACKAGES = {"nacre-host", "nacre-randomx", "nacre-store"}
NATIVE_WINDOWS_PACKAGES = {"nacre-p2p"}
MAC = "macos-15"
LINUX = "1.98.1"


def run(command, **kwargs):
    return subprocess.check_output(command, cwd=ROOT, text=True, **kwargs)


def workspace_targets():
    metadata = json.loads(run(["cargo", "metadata", "--locked", "--offline", "--no-deps", "--format-version", "1"]))
    return {package["name"]: package["targets"] for package in metadata["packages"]
            if package["id"] in metadata["workspace_members"]}


def target_key(package, target):
    return (package, target["kind"][0], target["name"])


def native_inventory(directory):
    for mode in ("test-list", "ignored-list"):
        command = VERIFY["cargo_command"](mode)
        command.insert(2, "--offline")
        print(f"Native {mode}: {shlex.join(command)}", flush=True)
        log = directory / f"{mode}.log"
        with log.open("w+", encoding="utf-8") as capture:
            code = subprocess.run(command, cwd=ROOT, stdout=capture, stderr=subprocess.STDOUT).returncode
            if code:
                capture.seek(0)
                print("".join(capture.readlines()[-35:]), file=sys.stderr, end="")
                raise ValueError(f"native {mode}: Cargo exited {code}")
    listed, ignored, _ = VERIFY["rust_listings"](directory)
    print(f"Native {VERIFY['UNIX'][MAC]}: {len(listed)} registered tests, {len(ignored)} ignored", flush=True)
    return {key: key in ignored for key in listed}


def windows_inventory(path, package, targets):
    """Read an unfiltered native Cargo execution log with every libtest row."""
    package_dir = ROOT / "crates" / package
    expected = {}
    for target in targets:
        key = target_key(package, target)
        if target["test"] and key[1] in ("lib", "rlib", "proc-macro", "bin", "test"):
            source = Path(target["src_path"]).relative_to(package_dir).as_posix()
            expected[source] = key
        if target["doctest"]:
            expected["doc:" + target["name"].replace("-", "_")] = (package, "doc", target["name"])

    found = set()
    rows, counts = {}, Counter()
    owner = running = None
    completed = False

    def require(condition, detail):
        if not condition:
            raise ValueError(f"{package}: {path}: {detail}")

    for line in path.read_text(encoding="utf-8-sig").splitlines():
        harness = re.fullmatch(r"\s*Running (?:unittests )?(\S+) \((.+)\)", line)
        doc = re.fullmatch(r"\s*Doc-tests (\S+)", line)
        start = re.fullmatch(r"running (\d+) tests?", line)
        row = re.fullmatch(r"test (.+) \.\.\. (ok|FAILED|ignored(?:, .*)?)", line)
        summary = re.fullmatch(r"test result: (ok|FAILED)\. (\d+) passed; (\d+) failed; (\d+) ignored; "
                               r"(\d+) measured; (\d+) filtered out; finished in [\d.]+s", line)
        if harness or doc:
            require(owner is None or completed, f"incomplete native harness {owner}")
            if harness:
                require(re.search(r"(?:x86_64|aarch64)-pc-windows-msvc[/\\]", harness[2]),
                        f"expected a Windows MSVC harness: {line.strip()}")
                source = harness[1].replace("\\", "/")
            else:
                source = "doc:" + doc[1]
            require(source in expected, f"unexpected native harness {source}")
            require(source not in found, f"duplicate native harness {source}")
            found.add(source)
            owner, running, completed = expected[source], None, False
            counts.clear()
        elif start:
            require(owner is not None and (running is None or (owner[1] == "doc" and completed)),
                    f"unexpected test run: {line}")
            running, completed = int(start[1]), False
            counts.clear()
        elif row:
            require(owner is not None and running is not None and not completed,
                    f"test row outside an active native harness: {line}")
            name = row[1].replace("\\", "/")
            if owner[1] == "doc":
                name = name.removesuffix(" - compile fail").removesuffix(" - should panic")
            key = (*owner, name)
            require(key not in rows, f"duplicate native test {key}")
            status = row[2].split(",")[0]
            counts[status] += 1
            rows[key] = status == "ignored"
        elif summary:
            observed = tuple(int(value) for value in summary.groups()[1:])
            wanted = (counts["ok"], counts["FAILED"], counts["ignored"], 0, 0)
            require(not completed and running == sum(wanted) and wanted == observed,
                    f"incomplete or filtered native harness {owner}: counted {wanted}, summary {observed}")
            require((summary[1] == "FAILED") == bool(counts["FAILED"]), f"inconsistent native summary: {line}")
            completed = True

    require(completed, f"incomplete native harness {owner}")
    require(found == expected.keys(), f"missing native harnesses {sorted(expected.keys() - found)}")
    require(rows, "native Windows listing contains zero tests")
    return rows


def sources_for_projection(workspace, skipped):
    sources = {}
    for package, targets in workspace.items():
        if package in skipped:
            continue
        for target in targets:
            key = target_key(package, target)
            if target["test"] and key[1] in ("lib", "rlib", "proc-macro", "bin", "test"):
                sources.update({(*key, name): defs for name, defs in source_tests(Path(target["src_path"])).items()})
    return sources


def cfg(target, toolchain=()):
    command = ["rustc", *toolchain, "--print", "cfg", "--target", target]
    return set(run(command).splitlines()) | {"test"}


def inventories(workspace, windows, directory, linux_toolchain):
    mac_target = VERIFY["UNIX"][MAC]
    native = native_inventory(directory)
    source = sources_for_projection(workspace, IR_PACKAGES)
    native_cfg = cfg(mac_target)
    result = {MAC: native}
    for runner, target in (VERIFY["UNIX"] | VERIFY["NATIVE"]).items():
        if runner == MAC:
            continue
        on_windows = runner in VERIFY["NATIVE"]
        toolchain = [] if on_windows or not linux_toolchain else [f"+{linux_toolchain}"]
        cross = IR["cross_inventory"](target, directory / target, toolchain, include_store=True)
        projected = project_rows(
            {key: ignored for key, ignored in native.items() if key[0] not in IR_PACKAGES or key[1] == "doc"},
            source, native_cfg, cfg(target, toolchain),
        )
        if on_windows:
            native_packages = {key[0] for key in windows}
            projected = {key: flag for key, flag in projected.items() if key[0] not in native_packages}
            projected.update(windows)
        ir_rows = {(*harness, name): ignored for harness, rows in cross.items() for name, ignored in rows.items()}
        result[runner] = projected | ir_rows
        print(f"{target}: {len(ir_rows)} IR rows, {len(projected)} native listing or source rows", flush=True)
    return result


def listing_arguments(arguments):
    paths = {}
    for argument in arguments:
        package, separator, path = argument.partition("=")
        if not separator or not package or not path:
            raise ValueError("expected --windows-listing PACKAGE=PATH")
        if package in paths:
            raise ValueError(f"{package}: supply only one native Windows listing")
        paths[package] = Path(path).resolve()
    missing = NATIVE_WINDOWS_PACKAGES - paths.keys()
    if missing:
        raise ValueError("missing native Windows listing for " + ", ".join(sorted(missing)) +
                         " (pass --windows-listing PACKAGE=PATH)")
    return paths


def diagnostic_inventories(paths, directory, linux_toolchain):
    os.environ["CARGO_NET_OFFLINE"] = "true"
    # The existing IR compiler runs relative to the workspace root.
    os.chdir(ROOT)
    host = next(line[6:] for line in run(["rustc", "-vV"]).splitlines() if line.startswith("host: "))
    if host != VERIFY["UNIX"][MAC]:
        raise ValueError(f"native macos-15 listing requires {VERIFY['UNIX'][MAC]}, found {host}")
    workspace = workspace_targets()
    windows = {}
    for package, path in paths.items():
        if package not in workspace:
            raise ValueError(f"{package}: not a workspace package")
        if package in IR_PACKAGES:
            raise ValueError(f"{package}: Windows registrations are extracted from target IR")
        try:
            rows = windows_inventory(path, package, workspace[package])
        except OSError as error:
            raise ValueError(f"{package}: {error}") from error
        windows.update(rows)
        print(f"{package}: {len(rows)} native Windows rows ({sum(rows.values())} ignored) from {path}", flush=True)
    return inventories(workspace, windows, directory, linux_toolchain)


def manifest_index(document):
    require = VERIFY["require"]
    require(isinstance(document, dict) and document.keys() <= VERIFY["PLATFORM_RUNNERS"].keys(),
            "expected platform inventory groups")
    index = {}
    for scope, rows in document.items():
        require(isinstance(rows, list), f"{scope}: expected a list of tests")
        for row in rows:
            require(isinstance(row, dict) and row.keys() == {"id", "ignored"}
                    and isinstance(row["id"], list) and len(row["id"]) == 4
                    and all(isinstance(part, str) and part for part in row["id"])
                    and type(row["ignored"]) is bool, f"{scope}: invalid inventory row {row!r}")
            key = tuple(row["id"])
            require(key not in index, f"duplicate platform test {key}")
            index[key] = (scope, row["ignored"])
    return index


def inventory_differences(expected, actual, inventories):
    observed = set().union(*(rows.keys() for rows in inventories.values()))
    by_name = {}
    for key in sorted(observed):
        by_name.setdefault((key[0], key[-1]), []).append(key)
    for key, (scope, ignored) in sorted(expected.items()):
        successor = LISTINGS["snapshot_successor"](key)
        if successor:
            yield f"obsolete snapshot test {key}; expected successor {successor}"
        elif key in actual:
            new_scope, new_ignored = actual[key]
            if scope != new_scope:
                yield f"platform scope changed for {key}: {scope} -> {new_scope}"
            if ignored != new_ignored:
                yield f"ignored status changed for {key}: {ignored} -> {new_ignored}"
        elif key in observed:
            yield f"test is now universal {key}; verify execution on all five runners before removing it"
        else:
            matches = by_name.get((key[0], key[-1]), [])
            if matches:
                yield f"test moved from {key}; matching names at {matches}"
            else:
                yield f"stale platform test {key}; absent from all five listings"
    for key in sorted(actual.keys() - expected.keys()):
        yield f"unrecorded platform test {key}: {actual[key][0]}"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("listings", nargs="?", type=Path, help="directory with all five native listing pairs")
    parser.add_argument("--manifest", type=Path, default=VERIFY["HOST_PLATFORM_TESTS"],
                        help="snapshot to compare (default: ci/tests/host-platform-tests.json)")
    parser.add_argument("--revision", help="require native CI receipts at this revision")
    parser.add_argument("--accepted-gap", action="append", default=[], metavar="TRIPLE",
                        help=f"declare {LISTINGS['WINDOWS_GAP']} missing and use the native ARM64 Windows inventory")
    parser.add_argument("--windows-listing", action="append", default=[], metavar="PACKAGE=PATH",
                        help="diagnostic mode: full package Cargo test capture from Windows, including ignored rows")
    parser.add_argument("--linux-toolchain", default=LINUX,
                        help=f"diagnostic mode: toolchain with both Linux targets (default: {LINUX})")
    args = parser.parse_args()
    try:
        manifest = args.manifest.resolve()
        if args.listings is not None:
            if args.windows_listing:
                raise ValueError("use native listing pairs or --windows-listing diagnostic input separately")
            rows = LISTINGS["load_inventories"](args.listings, VERIFY, revision=args.revision,
                                                accepted_gaps=set(args.accepted_gap))
        else:
            if args.revision is not None or args.accepted_gap:
                raise ValueError("--revision and --accepted-gap require native listing pairs")
            paths = listing_arguments(args.windows_listing)
            with tempfile.TemporaryDirectory(prefix="platform-tests-") as work:
                rows = diagnostic_inventories(paths, Path(work), args.linux_toolchain)
        result = RENDER(rows, VERIFY)
        expected = manifest_index(VERIFY["load"](manifest))
        previous = manifest.read_bytes()
        if previous == result.encode("utf-8"):
            mode = "Native listings" if args.listings is not None else "Cross diagnostic"
            print(f"{mode}: {manifest.name} matches")
            return 0
        actual = manifest_index(json.loads(result))
        print(f"Platform test inventory: {manifest.name} differs from listings", file=sys.stderr)
        for difference in inventory_differences(expected, actual, rows):
            print(difference, file=sys.stderr)
        if expected == actual:
            print("Snapshot bytes differ from the generator output", file=sys.stderr)
        sys.stdout.writelines(difflib.unified_diff(previous.decode("utf-8-sig").splitlines(keepends=True),
                                                   result.splitlines(keepends=True),
                                                   str(manifest), "generated"))
        return 1
    except (OSError, ValueError, subprocess.CalledProcessError, AssertionError, KeyError, TypeError) as error:
        print(f"Platform test inventory: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
