#!/usr/bin/env python3
"""Generate host-platform-tests.json from five native workspace listing pairs.

Place combined cargo test --workspace --locked
--message-format=json-render-diagnostics listings under one directory per
target triple. Use -- --list for test-list.log and -- --ignored --list for
ignored-list.log, with --target TRIPLE before the separator on Windows.
Capture all five on the same revision. Include each native CI result.json
to check receipt identities and revisions automatically.
"""

import argparse
import json
from pathlib import Path
import re
import runpy
import subprocess
import sys


MODES = ("test-list", "ignored-list")
WINDOWS_GAP = "x86_64-pc-windows-msvc"
WINDOWS_SOURCE = "windows-11-arm"
WORKSPACE_PACKAGES = {"nacre", "nacre-host", "nacre-p2p", "nacre-randomx", "nacre-store"}
SNAPSHOT_SUCCESSORS = {
    "catalog_snapshot_preserves_catalog_gap_evidence":
        "inspection_uses_the_committed_catalog_and_startup_refuses_gaps",
    "copies_committed_catalog_prefix_and_rejects_archive_symlinks":
        "startup_rechecks_the_approved_root_before_opening_writers",
}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("listings", type=Path)
    parser.add_argument("--revision", help="require native CI receipts at this revision")
    parser.add_argument("--accepted-gap", action="append", default=[], metavar="TRIPLE",
                        help=f"declare {WINDOWS_GAP} missing and use the native ARM64 Windows inventory")
    args = parser.parse_args()
    verify = runpy.run_path(str(Path(__file__).resolve().parents[1] / "verify-windows.py"))
    try:
        inventories = load_inventories(args.listings, verify, revision=args.revision,
                                       accepted_gaps=set(args.accepted_gap))
        sys.stdout.buffer.write(render_inventory(inventories, verify).encode("utf-8"))
    except (OSError, ValueError, KeyError, TypeError) as error:
        print(f"Platform test inventory: {error}", file=sys.stderr)
        return 1
    return 0


def snapshot_successor(key):
    package, kind, harness, name = key
    prefix = "status::snapshot::tests::"
    if (package, kind, harness) == ("nacre", "bin", "nacre") and name.startswith(prefix):
        successor = SNAPSHOT_SUCCESSORS.get(name.removeprefix(prefix))
        if successor:
            return (*key[:3], "local::daemon::tests::" + successor)
    return None


def read_listing_pair(directory, verify, *, target, require_receipt=False):
    require = verify["require"]
    captures = {}
    for mode in MODES:
        log = directory / f"{mode}.log"
        output = verify["read_log"](log)
        require(output.strip(), f"{log.name}: empty Cargo listing")
        require(not re.search(r"^\s*error(?:\[[^\]]+\])?:", output, re.M),
                f"{log.name}: Cargo error diagnostic")
        has_completion = any(line.startswith(verify["RUST_COMPLETION"]) for line in output.splitlines())
        if require_receipt or has_completion:
            output = verify["rust_capture"](directory, mode)
        if target in verify["MACHINES"]:
            command = subprocess.list2cmdline(verify["cargo_command"](mode, target))
            commands = [line for line in output.splitlines() if line.startswith("cargo ")]
            require(not commands or commands == [command],
                    f"{log.name}: expected Cargo command {command!r}, observed {commands}")
        captures[mode] = output
    listed, ignored, harnesses = verify["rust_listings"](directory, captures=captures, target=target)
    if target in verify["MACHINES"] and not any(owner[1] != "doc" for owner in harnesses):
        raise verify["ReceiptError"]("wrong_cargo_target", f"expected native Windows harnesses for {target}")
    require(ignored, "Cargo ignored listing contains zero tests")
    missing = WORKSPACE_PACKAGES - {key[0] for key in listed}
    require(not missing, f"missing platform test packages {sorted(missing)}")
    metadata = directory / "rust-doctests.json"
    if metadata.is_file():
        rows = verify["load"](metadata)
        require(isinstance(rows, list) and all(
            isinstance(row, list) and len(row) == 3 and row[1] == "doc"
            and all(isinstance(part, str) and part for part in row) for row in rows
        ), "rust-doctests.json: expected doctest harness IDs from Cargo metadata")
        expected = set(map(tuple, rows))
        require(len(expected) == len(rows), "rust-doctests.json: duplicate doctest harness")
        observed = {owner for owner in harnesses if owner[1] == "doc"}
        require(expected == observed, f"Cargo listing doctest harnesses: "
                f"missing {sorted(expected - observed)}; extra {sorted(observed - expected)}")
    return {key: key in ignored for key in listed}, harnesses


def platform_pairs(verify):
    return (("Linux", tuple(runner for runner in verify["UNIX"] if runner in verify["LINUX_RUNNERS"])),
            ("Windows", tuple(verify["NATIVE"])))


def load_inventories(listings, verify, *, revision=None, accepted_gaps=frozenset()):
    require = verify["require"]
    error_type = verify["ReceiptError"]
    targets = verify["UNIX"] | verify["NATIVE"]
    if accepted_gaps - {WINDOWS_GAP}:
        raise error_type("invalid_accepted_gap", f"--accepted-gap: only {WINDOWS_GAP} may be accepted, "
                         f"observed {sorted(accepted_gaps)}")
    if accepted_gaps:
        print(f"Declared gap: {WINDOWS_GAP} was not listed on its own hardware. "
              f"Native {WINDOWS_GAP} may not work.", file=sys.stderr)
    require_receipt = revision is not None or any(
        (listings / target / "result.json").exists() for target in targets.values()
    )
    inventories, harnesses = {}, {}
    for runner, target in targets.items():
        if target in accepted_gaps:
            continue
        directory = listings / target
        native = runner in verify["NATIVE"]
        try:
            if require_receipt:
                receipt = verify["load"](directory / "result.json")
                require(isinstance(receipt, dict), "result.json: expected a receipt object")
                identity = ("native" if native else "unix", runner, target)
                observed = tuple(receipt.get(field) for field in ("kind", "runner", "target"))
                require(observed == identity, f"result.json: expected {identity}, observed {observed}")
                observed_revision = receipt.get("revision")
                require(isinstance(observed_revision, str) and observed_revision,
                        "result.json: missing revision")
                if revision is None:
                    revision = observed_revision
                require(observed_revision == revision,
                        f"result.json: expected revision {revision}, observed {observed_revision}")
                steps = receipt.get("steps")
                require(isinstance(steps, dict), "result.json: expected phase statuses")
                phases = (*MODES, "tree") if native or "tree" in steps else MODES
                for phase in phases:
                    status = steps.get(phase)
                    if type(status) is not int or status != 0:
                        raise error_type("failed_listing_phase",
                                         f"result.json: expected {phase} status 0, observed {status!r}")
                verify["check_native_listing_provenance"](directory, receipt, revision)
            inventories[runner], harnesses[runner] = read_listing_pair(
                directory, verify, target=target, require_receipt=require_receipt,
            )
        except (OSError, ValueError, KeyError, TypeError) as error:
            raise error_type("invalid_listing", f"{target}: {error}") from error
    if accepted_gaps:
        gap_runner = next(runner for runner, target in verify["NATIVE"].items() if target == WINDOWS_GAP)
        inventories[gap_runner], harnesses[gap_runner] = inventories[WINDOWS_SOURCE], harnesses[WINDOWS_SOURCE]
    for label, (first, second) in platform_pairs(verify):
        wanted, actual = harnesses[first], harnesses[second]
        require(wanted == actual, f"{label} listing harnesses differ: "
                f"{second} missing {sorted(wanted - actual)}; extra {sorted(actual - wanted)}")
    if accepted_gaps:
        print(f"Accepted gap: {WINDOWS_GAP} inventory supplied by {verify['NATIVE'][WINDOWS_SOURCE]}.",
              file=sys.stderr)
    return inventories


def render_inventory(inventories, verify):
    require = verify["require"]
    compare = verify["compare_test_indexes"]
    runners = (verify["UNIX"] | verify["NATIVE"]).keys()
    require(runners == inventories.keys(), f"expected all five runner inventories: "
            f"missing {sorted(runners - inventories.keys())}; extra {sorted(inventories.keys() - runners)}")
    for runner, rows in inventories.items():
        require(rows, f"{runner}: empty Rust inventory")
    for label, (first, second) in platform_pairs(verify):
        compare(inventories[first], inventories[second], f"{label} inventory ({second})")
    scopes = {frozenset(runners): group for group, runners in verify["PLATFORM_RUNNERS"].items()}
    groups = {group: [] for group in scopes.values()}
    for key in sorted(set().union(*(rows.keys() for rows in inventories.values()))):
        successor = snapshot_successor(key)
        require(successor is None, f"obsolete snapshot test {key}; expected successor {successor}")
        observed = {runner: rows[key] for runner, rows in inventories.items() if key in rows}
        flags = set(observed.values())
        require(len(flags) == 1, f"{key}: ignored status differs across targets: {observed}")
        if observed.keys() != inventories.keys():
            scope = frozenset(observed)
            require(scope in scopes, f"{key}: unsupported runner scope {sorted(scope)}")
            groups[scopes[scope]].append(json.dumps(dict(id=key, ignored=flags.pop())))

    rendered = [f'  "{group}": [\n    ' + ",\n    ".join(entries) + "\n  ]"
                for group, entries in groups.items() if entries]
    return "{\n" + ",\n".join(rendered) + "\n}\n"


if __name__ == "__main__":
    sys.exit(main())
