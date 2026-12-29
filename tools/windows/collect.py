#!/usr/bin/env python3
"""Turn Windows run output into the report.json files that qualify.py reads.

Two modes, both refusing to overwrite anything:

    runner  --run DIR [--run DIR ...] --revision SHA --out EVIDENCE [--host H] [--target T]
        One folder per tools/windows/run-windows-all.ps1 run (its "Results in" folder). Each
        <suite>.summary.txt becomes the report for suite:<suite> in that run's context, with setup.log
        and the suite's Log= file as its logs and the summary's status and commands. Setup,
        summaries and suite logs must record `revision=<full SHA>` equal to --revision. Suite
        context and elevation must match setup, and setup must describe the requested native
        host and target.

    cell    --evidence NAME --host H --target T [--context C] --revision SHA --status pass|fail
            --log FILE [--log FILE ...] --out EVIDENCE
        One report for any other matrix cell (for example agenthub from packaging/windows/verify.ps1
        and the windows_bundle test log). Each log must record `revision=<full SHA>`.

Pass counts prefer Cargo totals, then verifier checks, then command exits. Failures from all
three sources count even when Cargo passes. Logs are copied into the report folder and hashed.
A NOT RUN suite becomes a skipped report, which qualify refuses.
"""

import argparse
import hashlib
import json
from pathlib import Path, PureWindowsPath
import re
import shutil
import sys

SCHEMA = "nacre.windows.report/1"
FULL_SHA = re.compile(r"[0-9a-f]{40}")
REVISION_LINE = re.compile(r"\brevision=([0-9a-f]{7,64})\b")
RUN_IDENTITY = r"Context=(\w+) User=.+ Elevated=(True|False)"
SUITE_LINE = re.compile(rf"Suite=([a-z][a-z0-9-]*) {RUN_IDENTITY}")
SETUP_LINE = re.compile(rf"{RUN_IDENTITY} OS=(\w+) Process=(\w+)")
RUST_HOST_LINE = re.compile(r"^host: (\S+)\r?$", re.MULTILINE)
STATUS_LINE = re.compile(r"^Status=(PASS|FAIL|NOT RUN)\b")
EXIT_LINE = re.compile(r"^Exit (-?\d+) \|")
LOG_LINE = re.compile(r"^Log=(.+)$")
CARGO_RESULT = re.compile(r"^test result: (?:ok|FAILED)\. (\d+) passed; (\d+) failed; (\d+) ignored;")
CHECK_LINE = re.compile(r"^status=(pass|fail) check=")
STATUSES = {"PASS": "pass", "FAIL": "fail", "NOT RUN": "skipped"}
CONTEXTS = ("ssh", "task", "standard")
NATIVE_PLATFORMS = {
    "windows-arm64": ("Arm64", "aarch64-pc-windows-msvc"),
    "windows-x64": ("X64", "x86_64-pc-windows-msvc"),
}


class CollectError(Exception):
    pass


def require(condition, message):
    if not condition:
        raise CollectError(message)


def read_text(path):
    return path.read_bytes().decode("utf-8-sig", errors="replace")


def recorded_revisions(text):
    return set(REVISION_LINE.findall(text))


def check_revision(revision, text, where):
    found = recorded_revisions(text)
    require(found, f"{where} records no revision=<full SHA>; the runner must log the full commit id")
    short = [value for value in found if len(value) < 40]
    require(not short, f"{where} records only a short revision {sorted(short)}; log the full commit id")
    require(found == {revision}, f"{where} records revision {sorted(found)}, expected {revision}")


def counts_from(texts):
    cargo = [0, 0, 0]
    cargo_lines = 0
    exits = [0, 0]
    checks = [0, 0]
    for text in texts:
        for line in text.splitlines():
            stripped = line.strip()
            match = CARGO_RESULT.match(stripped)
            if match:
                cargo_lines += 1
                cargo = [total + int(value) for total, value in zip(cargo, match.groups())]
                continue
            match = EXIT_LINE.match(stripped)
            if match:
                exits[int(match.group(1)) != 0] += 1
                continue
            match = CHECK_LINE.match(stripped)
            if match:
                checks[match.group(1) == "fail"] += 1
    passed = cargo[0] if cargo_lines else (checks[0] if any(checks) else exits[0])
    failed = cargo[1] + checks[1] + exits[1]
    ignored = cargo[2]
    return {"passed": passed, "failed": failed, "ignored": ignored, "skipped": 0}


def write_report(out, folder_name, cell, revision, status, logs, commands=(), machine=None):
    """Copy logs into a new report folder and write report.json. Returns the folder."""
    evidence, host, target, context = cell
    folder = out / folder_name
    require(not folder.exists(), f"{folder} already exists; collect into a fresh evidence folder")
    names = [name for name, _ in logs]
    folded = {name.casefold() for name in names}
    require("report.json" not in folded, "report.json is a reserved log name")
    require(len(folded) == len(names), f"duplicate log names {names}")
    folder.mkdir(parents=True)
    digests = {}
    for name, source in logs:
        target_file = folder / name
        shutil.copyfile(source, target_file)
        digests[name] = hashlib.sha256(target_file.read_bytes()).hexdigest()
    texts = [read_text(folder / name) for name in names]
    counts = counts_from(texts)
    report = {
        "schema": SCHEMA,
        "revision": revision,
        "evidence": evidence,
        "host": host,
        "target": target,
        "status": "fail" if status == "pass" and counts["failed"] else status,
        "counts": counts,
        "logs": digests,
    }
    if context:
        report["context"] = context
    if machine:
        report["machine"] = machine
    if commands:
        report["commands"] = list(commands)
    (folder / "report.json").write_text(json.dumps(report, indent=1) + "\n", encoding="utf-8")
    return folder


def suite_identity(text, path):
    header = SUITE_LINE.fullmatch(text.partition("\n")[0].rstrip("\r"))
    require(header, f"{path}: expected a Suite= header with context and elevation")
    return header.groups()


def parse_summary(text, path):
    lines = text.splitlines()
    statuses = [STATUS_LINE.match(line) for line in lines]
    statuses = [match.group(1) for match in statuses if match]
    require(len(statuses) == 1, f"{path}: expected exactly one Status= line, found {len(statuses)}")
    log = next((LOG_LINE.match(line).group(1).strip() for line in lines if LOG_LINE.match(line)), None)
    commands = [line.split("|", 1)[1].strip() for line in lines if EXIT_LINE.match(line)]
    return STATUSES[statuses[0]], log, commands


def collect_runner(runs, revision, out, host, target, machine=None):
    written = []
    seen = set()
    for run in runs:
        setup = run / "setup.log"
        require(setup.is_file(), f"{run} has no setup.log")
        setup_text = read_text(setup)
        check_revision(revision, setup_text, str(setup))
        metadata = SETUP_LINE.fullmatch(setup_text.partition("\n")[0].rstrip("\r"))
        require(metadata, f"{setup}: expected a setup header with context, elevation and architecture")
        context, elevated, os_arch, process_arch = metadata.groups()
        require(context in CONTEXTS, f"{setup}: unknown context {context!r}")
        require((context == "task") == (elevated == "True"), f"{setup}: wrong elevation for context {context}")
        architecture, native_target = NATIVE_PLATFORMS.get(host, (None, None))
        require(os_arch == process_arch == architecture,
                f"{setup}: OS/process architecture {os_arch}/{process_arch} does not match {host}")
        require(target == native_target and set(RUST_HOST_LINE.findall(setup_text)) == {target},
                f"{setup}: recorded Rust host must match requested native target {target} for {host}")
        summaries = sorted(run.glob("*.summary.txt"))
        require(summaries, f"{run} has no <suite>.summary.txt")
        for summary in summaries:
            summary_text = read_text(summary)
            check_revision(revision, summary_text, str(summary))
            suite, summary_context, summary_elevated = suite_identity(summary_text, summary)
            status, log, commands = parse_summary(summary_text, summary)
            require(summary.name == f"{suite}.summary.txt", f"{summary} names suite {suite}")
            require(summary_context == context, f"{summary}: context {summary_context} does not match setup {context}")
            require(summary_elevated == elevated, f"{summary}: elevation {summary_elevated} does not match setup {elevated}")
            require((suite, context) not in seen, f"two runs report {suite} in context {context}")
            seen.add((suite, context))
            # The summary repeats the suite log's Cargo totals, and qualify sums every listed log,
            # so a suite that ran lists its full log; one that did not lists its NOT RUN summary.
            logs = [("setup.log", setup)]
            if log:
                # The runner records the Windows path; the folder may have been copied elsewhere.
                local = run / PureWindowsPath(log).name
                require(local.is_file(), f"{summary}: its log {local.name} is missing from {run}")
                log_text = read_text(local)
                check_revision(revision, log_text, str(local))
                require(suite_identity(log_text, local) == (suite, context, elevated),
                        f"{local}: suite, context or elevation does not match {summary}")
                logs.append((local.name, local))
            elif status != "skipped":
                raise CollectError(f"{summary}: a suite that ran must name its Log=")
            else:
                logs.append((summary.name, summary))
            cell = (f"suite:{suite}", host, target, context)
            written.append(write_report(out, f"suite_{suite}-{host}-{target}-{context}", cell, revision, status,
                                        logs, commands, machine))
    return written


def collect_cell(evidence, host, target, context, revision, status, logs, out, machine=None):
    named = []
    for log in logs:
        require(log.is_file(), f"{log} is not a file")
        check_revision(revision, read_text(log), str(log))
        named.append((log.name, log))
    name = "-".join(part for part in (evidence, host, target, context) if part).replace(":", "_")
    return write_report(out, name, (evidence, host, target, context), revision, status, named, (), machine)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    modes = parser.add_subparsers(dest="mode", required=True)
    runner = modes.add_parser("runner")
    runner.add_argument("--run", action="append", required=True, type=Path)
    cell = modes.add_parser("cell")
    cell.add_argument("--evidence", required=True)
    cell.add_argument("--context")
    cell.add_argument("--status", required=True, choices=("pass", "fail"))
    cell.add_argument("--log", action="append", required=True, type=Path)
    for mode in (runner, cell):
        mode.add_argument("--revision", required=True)
        mode.add_argument("--out", required=True, type=Path)
        mode.add_argument("--host", default="windows-arm64")
        mode.add_argument("--target", default="aarch64-pc-windows-msvc")
        mode.add_argument("--machine")
    args = parser.parse_args(argv)
    try:
        require(FULL_SHA.fullmatch(args.revision), f"--revision must be a full lowercase SHA, not {args.revision!r}")
        if args.mode == "runner":
            written = collect_runner(args.run, args.revision, args.out, args.host, args.target, args.machine)
        else:
            written = [collect_cell(args.evidence, args.host, args.target, args.context, args.revision,
                                    args.status, args.log, args.out, args.machine)]
    except (CollectError, OSError) as error:
        print(f"collect: {error}", file=sys.stderr)
        return 2
    for folder in written:
        print(folder / "report.json")
    return 0


if __name__ == "__main__":
    sys.exit(main())
