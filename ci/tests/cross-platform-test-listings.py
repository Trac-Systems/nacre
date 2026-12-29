#!/usr/bin/env python3
"""Read host and RandomX test registrations from cross-target Rust harness IR.

These harnesses can emit IR without a target SDK or linker. Put Cargo-style
listings in OUTPUT. The full workspace inventories used by the generator also
need the remaining packages, which can be listed with native Cargo.
"""

import argparse
from collections import defaultdict
import json
from pathlib import Path
import re
import subprocess


def test_rows(path):
    constants = {}
    harness = None
    with path.open() as ir:
        for line in ir:
            if line.startswith("@alloc_"):
                symbol, value = line.split(" = ", 1)
                constants[symbol] = value
            elif "call void" in line and "test_main_static(" in line:
                assert harness is None, (path, line)
                harness = line
    assert harness is not None, path
    count = int(re.search(r", i64 (\d+)\)", harness)[1])
    if not count:
        return {}
    table = re.search(r"@alloc_\w+", harness)[0]
    descriptors = re.findall(r"ptr (@alloc_\w+)", constants[table])
    assert len(descriptors) == count, (path, count, descriptors)
    rows = {}
    for address in descriptors:
        desc = constants[address]
        string = constants[re.search(r"ptr (@alloc_\w+)", desc)[1]]
        name = re.search(r' c"([^"]+)"', string)[1]
        # The ignore flag starts the final four status bytes in Rust 1.99.1
        # and 1.98.1. Check the encoding against a canary on every target.
        width, raw = re.findall(r'\[(\d+) x i8\] c"([^"]+)"', desc)[-1]
        decoded = re.sub(r"\\([\dA-F]{2})", lambda match: chr(int(match[1], 16)), raw)
        assert len(decoded) == int(width) and ord(decoded[-4]) in (0, 1), (name, raw)
        assert name not in rows, (path, name)
        rows[name] = bool(ord(decoded[-4]))
    return rows


def cargo_libraries(toolchain, target, windows, *, include_store=False):
    command = ["cargo", *toolchain, "build", "--locked", "--offline", "--target", target,
               "-p", "nacre-host", "--lib", "--message-format=json"]
    if windows:
        # Use the dev feature set for the host library and its tests. In
        # particular the pipe tests exchange HANDLEs through these crates.
        command.extend(["--features", "windows-sys/Win32_System_Memory"])
    if include_store:
        # The store registrations need the Rust libraries but no target C SDK.
        command.extend(["-p", "nacre-store", "-p", "nacre-codec",
                        "--features", "blake3/pure,blake3/no_neon"])
    if toolchain:
        command.append("--ignore-rust-version")
    output = subprocess.check_output(command, text=True)
    libraries = defaultdict(set)
    for line in output.splitlines():
        artifact = json.loads(line)
        if artifact["reason"] == "compiler-artifact":
            name = artifact["target"]["name"]
            for filename in artifact["filenames"]:
                path = Path(filename)
                if path.suffix == ".rmeta":
                    # The target-root rlib can still point at an earlier
                    # build with a different feature set after a cache hit.
                    path = path.with_suffix(".rlib")
                if path.suffix == ".rlib" and path.parent.name == "deps" and path.is_file():
                    libraries[name].add(path.resolve())
    # Host proc macros may live outside the target directory. Do not select
    # a library by name if Cargo emitted two versions.
    return {name: next(iter(paths)) for name, paths in libraries.items() if len(paths) == 1}


def emit_listings(output, inventories):
    for filename, only_ignored in [("test-list", False), ("ignored-list", True)]:
        with (output / (filename + ".log")).open("w") as log:
            print('{"reason":"build-finished","success":true}', file=log)
            for index, ((package, kind, name), rows) in enumerate(sorted(inventories.items())):
                exe = f"{name}-{index}.exe"
                artifact = dict(reason="compiler-artifact", package_id=f"{package}@0.0.1",
                                target=dict(kind=[kind], name=name), profile=dict(test=True),
                                executable=exe)
                print(json.dumps(artifact), f"     Running {name} ({exe})", sep="\n", file=log)
                selected = [test for test, ignored in rows.items() if not only_ignored or ignored]
                for test in sorted(selected):
                    print(f"{test}: test", file=log)
                print(f"{len(selected)} tests, 0 benchmarks", file=log)


def cross_inventory(target, output, toolchain, *, include_store=False):
    output.mkdir(parents=True, exist_ok=True)
    windows = target.endswith("-windows-msvc")
    description = ["nacre-host", "nacre-randomx"]
    if include_store:
        description.append("nacre-store")
    print(f"{target}: emitting test harness IR for {', '.join(description)} "
          f"(Rust {toolchain[0][1:] if toolchain else 'from rust-toolchain.toml'})", flush=True)
    libs = cargo_libraries(toolchain, target, windows, include_store=include_store)
    target_deps = libs["nacre_host"].parent
    host_deps = target_deps.parents[2] / "debug/deps"
    base = ["rustc", *toolchain, "--edition=2024", "--target", target,
            "-L", f"dependency={target_deps}", "-L", f"dependency={host_deps}", "-L", f"dependency={output}"]

    def compile_source(source, name, dependencies, mode, destination):
        externs = [arg for library in dependencies for arg in ("--extern", f"{library}={libs[library]}")]
        subprocess.run([*base, *externs, "--crate-name", name, *mode, source, "-o", destination], check=True)

    def registrations(source, name, dependencies):
        ir = output / f"{name}.ll"
        compile_source(source, name, dependencies, ["--test", "--emit=llvm-ir"], ir)
        return test_rows(ir)

    canary = output / "ignore_canary.rs"
    canary.write_text("#[test] fn listed() {}\n#[test] #[ignore] fn ignored() {}\n")
    assert registrations(canary, "ignore_canary", []) == {"ignored": True, "listed": False}
    host = Path("crates/nacre-host")
    randomx = Path("crates/nacre-randomx")
    dependencies = ["windows_sys", "getrandom", "tokio"] if windows else ["libc"]
    inventories = {
        ("nacre-host", "lib", "nacre_host"): registrations(host / "src/lib.rs", "nacre_host", dependencies),
        ("nacre-randomx", "rlib", "nacre_randomx"):
            registrations(randomx / "src/lib.rs", "nacre_randomx", ["nacre_host"]),
    }
    for source in sorted((host / "tests").glob("*.rs")):
        inventories["nacre-host", "test", source.stem] = registrations(
            source, source.stem, [*dependencies, "nacre_host"])
    libs["nacre_randomx"] = output / "libnacre_randomx.rlib"
    compile_source(randomx / "src/lib.rs", "nacre_randomx", ["nacre_host"],
                   ["--crate-type=rlib"], libs["nacre_randomx"])
    for source in sorted((randomx / "tests").glob("*.rs")):
        inventories["nacre-randomx", "test", source.stem] = registrations(
            source, source.stem, ["nacre_host", "nacre_randomx"])
    if include_store:
        store = Path("crates/nacre-store")
        dependencies = ["nacre_codec", "nacre_model", "nacre_host" if windows else "rustix"]
        inventories["nacre-store", "lib", "nacre_store"] = registrations(
            store / "src/lib.rs", "nacre_store", dependencies)
        for source in sorted((store / "tests").glob("*.rs")):
            inventories["nacre-store", "test", source.stem] = registrations(
                source, source.stem, [*dependencies, "nacre_store"])
    for package in description:
        rows = [flag for key, tests in inventories.items() if key[0] == package for flag in tests.values()]
        print(f"{target} {package}: {len(rows)} registered tests, {sum(rows)} ignored", flush=True)
    return inventories


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target")
    parser.add_argument("output", type=Path)
    parser.add_argument("--toolchain")
    args = parser.parse_args()
    toolchain = [f"+{args.toolchain}"] if args.toolchain else []
    output = args.output.resolve()
    emit_listings(output, cross_inventory(args.target, output, toolchain))


if __name__ == "__main__":
    main()
