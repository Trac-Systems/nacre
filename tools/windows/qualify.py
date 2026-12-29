#!/usr/bin/env python3
"""Check one revision's Windows release evidence against the release matrix.

Each matrix cell needs exactly one current report named `report.json` somewhere
under the evidence folder. The checker refuses absent, duplicate, stale (other
revision), skipped, failed, unknown and malformed evidence. Cells on native
Intel/AMD Windows are an accepted gap: with no report they are listed as
`accepted-gap`, never counted as verified. It only reads evidence and
never releases or publishes anything.
"""

import argparse
from collections import defaultdict
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import subprocess
import sys

SCHEMA = "nacre.windows.report/1"
ROOT = Path(__file__).resolve().parents[2]

ARM = "aarch64-pc-windows-msvc"
X64 = "x86_64-pc-windows-msvc"
MAC = "aarch64-apple-darwin"
LINUX = "x86_64-unknown-linux-gnu"

# The evidence hosts are a Windows 11 ARM64 machine, a macOS ARM64 machine and an
# x64 Linux host with an NVIDIA GPU. None of them is a native Intel/AMD Windows
# machine, so the native x64 cells are the accepted gap.
NATIVE = {"windows-arm64": ARM, "windows-x64": X64}
GAP_HOST = "windows-x64"
GAP_REASON = ("native Intel/AMD Windows (x86_64-pc-windows-msvc) is an accepted gap "
              "and may not work; there is no native test host and no evidence")
CONTEXTS = ("ssh", "task", "standard")
# Suites whose cases run under each account context on the Windows ARM64 host.
CONTEXT_SUITES = ("approved-roots", "durable-state", "connections", "terminal", "daemon-startup",
                  "client-interfaces", "agent-files", "interface-parity")
# Windows suites with their own cell. The native suite, CUDA and AgentHub use separate named cells.
SUITES = ("host-measurement", "private-files", "processes-consoles", "named-pipes", "randomx-parity",
          "model-storage", "archive-recovery", "export-staging", "wallet-keystore", "peer-recovery",
          "sidecar-runtime", "supervisor-ipc", "cpu-scoring", "learning-pilot") + CONTEXT_SUITES
# Device and fresh-run cells must run every case, so no ignored count is allowed.
NO_IGNORED = ("collision", "power-cut:", "fixture-comparison", "cpu-comparison", "cuda", "agenthub",
              "emulated-smoke")

REQUIRED = ("schema", "revision", "evidence", "host", "target", "status", "counts", "logs")
OPTIONAL = ("context", "machine", "commands")
COUNTS = ("passed", "failed", "ignored", "skipped")
STATUSES = ("pass", "fail", "skipped")
FULL_SHA = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}")
LOG_REVISION = re.compile(r"\brevision=([0-9a-f]{40}(?:[0-9a-f]{24})?)\b")
AGENTHUB_RECEIPT = re.compile(
    r"^revision=([0-9a-f]{40})[ \t]+(?:target=[^ \t]+[ \t]+)?sha256=([0-9a-f]{64})(?:[ \t]|$)"
)
CARGO_RESULT = re.compile(r"^test result: (?:ok|FAILED)\. (\d+) passed; (\d+) failed; (\d+) ignored;")
# Cross-check skips, runner statuses and Python unittest skips.
SKIP_LINE = re.compile(r"^\s*(?:skipped:|status=(?:skipped|not run)\b)|\.\.\. skipped\b|\(skipped=[1-9]",
                       re.IGNORECASE)
JSON_SKIP = re.compile(r'"skipped"\s*:\s*(?:true\b|[1-9])', re.IGNORECASE)
FAIL_LINE = re.compile(r"^(?:status=fail check=|Exit -?0*[1-9]\d* \|)")


def matrix():
    """Return {cell: gap reason or None}. A cell is (evidence, host, target, context)."""
    cells = {}
    for host, target in NATIVE.items():
        gap = GAP_REASON if host == GAP_HOST else None
        names = ["native-suite", "collision", "power-cut:ledger", "power-cut:archive", "fixture-comparison",
                 "cpu-comparison", "cuda", "agenthub"]
        for name in names:
            cells[(name, host, target, None)] = gap
        for suite in SUITES:
            contexts = CONTEXTS if suite in CONTEXT_SUITES else (None,)
            for context in contexts:
                cells[(f"suite:{suite}", host, target, context)] = gap
    # Separate x64 smoke under emulation on the Windows ARM64 host. It earns no native credit.
    cells[("emulated-smoke", "windows-arm64", X64, None)] = None
    for host in ("macos", "linux"):
        for target in (X64, ARM):
            cells[("cross", host, target, None)] = None
    cells[("unix", "macos", MAC, None)] = None
    cells[("unix", "linux", LINUX, None)] = None
    # The Linux CUDA run supplies device comparison evidence for its target.
    cells[("cuda", "linux", LINUX, None)] = None
    return cells


def label(cell):
    evidence, host, target, context = cell
    return " / ".join(part for part in (evidence, host, target, context) if part)


class Refusal(ValueError):
    def __init__(self, kind, message):
        super().__init__(f"{kind}: {message}")
        self.kind = kind


def refuse(condition, kind, message):
    if not condition:
        raise Refusal(kind, message)


def load(path):
    def unique(pairs):
        fields = {}
        for key, value in pairs:
            refuse(key not in fields, "malformed", f"duplicate field {key!r}")
            fields[key] = value
        return fields

    try:
        return json.loads(path.read_text(encoding="utf-8-sig"), object_pairs_hook=unique)
    except Refusal:
        raise
    except ValueError as error:
        raise Refusal("malformed", f"not JSON: {error}") from error


def identity(report):
    """Read the cell a report claims, before anything else is trusted."""
    refuse(isinstance(report, dict), "malformed", "expected a report object")
    refuse(report.get("schema") == SCHEMA, "malformed", f"expected schema {SCHEMA!r}")
    missing = [key for key in REQUIRED if key not in report]
    unexpected = sorted(report.keys() - set(REQUIRED) - set(OPTIONAL))
    refuse(not missing and not unexpected, "malformed", f"missing {missing}; unexpected {unexpected}")
    for key in ("revision", "evidence", "host", "target"):
        refuse(isinstance(report[key], str) and report[key], "malformed", f"{key} must be a nonempty string")
    context = report.get("context")
    refuse(context is None or (isinstance(context, str) and context), "malformed",
           "context must be a nonempty string when present")
    return (report["evidence"], report["host"], report["target"], context)


def read_logs(folder, logs):
    refuse(isinstance(logs, dict) and logs, "malformed", "logs must map at least one file to its SHA-256")
    texts = {}
    for name, digest in logs.items():
        path = PurePosixPath(name)
        refuse(isinstance(digest, str) and re.fullmatch(r"[0-9a-f]{64}", digest), "malformed",
               f"{name}: expected a lowercase SHA-256")
        refuse(name and not path.is_absolute() and ".." not in path.parts and "\\" not in name and ":" not in name,
               "malformed", f"{name}: log paths are relative to the report folder")
        file = folder.joinpath(*path.parts)
        refuse(file.is_file() and not file.is_symlink(), "missing-log", f"{name} is not a regular file")
        refuse(file.resolve().is_relative_to(folder.resolve()), "malformed", f"{name} leaves the report folder")
        data = file.read_bytes()
        refuse(hashlib.sha256(data).hexdigest() == digest, "changed-log", f"{name}: SHA-256 differs from the report")
        texts[name] = data.decode("utf-8-sig", errors="replace")
    return texts


def check_report(folder, report, revision, cell):
    """Return the verified counts for one report or raise a Refusal."""
    refuse(report["revision"] == revision, "stale", f"revision {report['revision']}, expected {revision}")
    status = report["status"]
    refuse(status in STATUSES, "malformed", f"status must be one of {list(STATUSES)}")
    refuse(status != "skipped", "skipped", "report status is skipped")
    counts = report["counts"]
    refuse(isinstance(counts, dict) and counts.keys() == set(COUNTS)
           and all(type(counts[key]) is int and counts[key] >= 0 for key in COUNTS),
           "malformed", f"counts must give nonnegative integers for exactly {list(COUNTS)}")
    refuse(status == "pass", "failed", f"report status is fail with {counts['failed']} failed")
    refuse(counts["failed"] == 0, "malformed", f"status pass disagrees with {counts['failed']} failed")
    refuse(counts["skipped"] == 0, "skipped", f"{counts['skipped']} skipped")
    refuse(counts["passed"] > 0, "skipped", "no case passed, so nothing ran")
    if cell[0].startswith(NO_IGNORED):
        refuse(counts["ignored"] == 0, "skipped", f"{counts['ignored']} ignored on a device or fresh-run cell")
    commands = report.get("commands", [])
    refuse(isinstance(commands, list) and all(isinstance(item, str) for item in commands), "malformed",
           "commands must be a list of strings")
    refuse(isinstance(report.get("machine", ""), str), "malformed", "machine must be a string")

    texts = read_logs(folder, report["logs"])
    seen = set()
    cargo = [0, 0, 0]
    cargo_lines = 0
    for name, text in texts.items():
        refuse(not JSON_SKIP.search(text), "skipped", f"{name}: JSON records a skip")
        for line in text.splitlines():
            seen.update(LOG_REVISION.findall(line))
            refuse(not SKIP_LINE.search(line), "skipped", f"{name}: {line.strip()}")
            stripped = line.strip()
            refuse(not FAIL_LINE.match(stripped), "failed", f"{name}: {stripped}")
            match = CARGO_RESULT.match(stripped)
            if match:
                cargo_lines += 1
                cargo = [total + int(value) for total, value in zip(cargo, match.groups())]
    refuse(seen, "stale", "no log records revision=<full SHA>")
    refuse(seen == {revision}, "stale", f"logs record other revisions {sorted(seen - {revision})}")
    if cell[0] == "agenthub":
        refuse(len(texts) >= 2, "artifact-mismatch", "the verifier and artifact test logs are both required")
        artifact_digests = set()
        for name, text in texts.items():
            digests = {match[2] for line in text.splitlines()
                       if (match := AGENTHUB_RECEIPT.match(line)) and match[1] == revision}
            refuse(len(digests) == 1, "artifact-mismatch", f"{name}: expected one artifact SHA-256 beside the revision")
            artifact_digests.update(digests)
        refuse(len(artifact_digests) == 1, "artifact-mismatch", "AgentHub logs report different artifact digests")
    if cargo_lines:
        wanted = [counts["passed"], counts["failed"], counts["ignored"]]
        refuse(cargo == wanted, "malformed",
               f"Cargo results sum to passed/failed/ignored {cargo}, the report says {wanted}")
    return counts


def revision_problem(revision):
    """Return why the revision cannot be qualified, or None."""
    if not FULL_SHA.fullmatch(revision):
        return f"--revision must be a full lowercase commit SHA, not {revision!r}"
    try:
        kind = subprocess.run(["git", "-C", str(ROOT), "cat-file", "-t", revision], capture_output=True,
                              text=True, check=False).stdout.strip()
    except OSError as error:
        return f"cannot run git to check the revision: {error}"
    return None if kind == "commit" else f"{revision} is not a commit in this checkout"


def qualify(evidence, revision):
    """Return the qualification record for one evidence folder."""
    cells = matrix()
    refused = []
    claims = defaultdict(list)
    sources = sorted(evidence.rglob("report.json")) if evidence.is_dir() else []
    for source in sources:
        where = source.relative_to(evidence).as_posix()
        try:
            report = load(source)
            cell = identity(report)
        except (OSError, Refusal) as error:
            refused.append(dict(report=where, kind=getattr(error, "kind", "unreadable"), reason=str(error)))
            continue
        if cell not in cells:
            refused.append(dict(report=where, kind="unknown-cell", reason=f"unknown-cell: {label(cell)} "
                                "is not in the release matrix"))
            continue
        claims[cell].append((where, source.parent, report))

    rows = []
    for cell, gap in sorted(cells.items(), key=lambda item: tuple(part or "" for part in item[0])):
        evidence_name, host, target, context = cell
        row = dict(evidence=evidence_name, host=host, target=target)
        if context:
            row["context"] = context
        found = claims.get(cell, [])
        if len(found) > 1:
            where = [entry[0] for entry in found]
            row.update(status="refused", reason=f"duplicate: {len(found)} reports {where}")
            refused.extend(dict(report=entry, kind="duplicate", reason=f"duplicate: {label(cell)}")
                           for entry in where)
        elif not found:
            if gap:
                row.update(status="accepted-gap", reason=gap)
            else:
                row.update(status="absent", reason="absent: no report for this cell")
        else:
            where, folder, report = found[0]
            row["report"] = where
            try:
                counts = check_report(folder, report, revision, cell)
                row.update(status="verified", counts=counts)
            except (OSError, Refusal) as error:
                kind = getattr(error, "kind", "unreadable")
                row.update(status="failed" if kind == "failed" else "refused", reason=str(error))
                refused.append(dict(report=where, kind=kind, reason=str(error)))
        rows.append(row)

    totals = defaultdict(int)
    for row in rows:
        totals[row["status"]] += 1
    qualified = not refused and all(row["status"] in ("verified", "accepted-gap") for row in rows)
    if not evidence.is_dir():
        refused.append(dict(report=str(evidence), kind="absent", reason="absent: evidence folder does not exist"))
        qualified = False
    return dict(schema="nacre.windows.qualification/1", revision=revision, verdict="QUALIFIED" if qualified else "OPEN",
                totals=dict(sorted(totals.items())), cells=rows, refused=refused)


def summary(record):
    totals = record["totals"]
    parts = [f"{totals.get(name, 0)} {name}" for name in ("verified", "accepted-gap", "absent", "failed", "refused")]
    extra = len(record["refused"])
    text = f"{record['verdict']} {record['revision']}: " + ", ".join(parts) + f"; {extra} refused reports"
    if record["verdict"] == "QUALIFIED" and totals.get("accepted-gap"):
        text += f". Accepted gap, not verified: {totals['accepted-gap']} native Intel/AMD Windows cells"
    return text


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--revision", help="full commit SHA the evidence must record")
    parser.add_argument("--evidence", type=Path, help="folder holding this revision's report.json files")
    parser.add_argument("--record", type=Path, help="also write the qualification record to this new file")
    parser.add_argument("--matrix", action="store_true", help="print the matrix cells and exit")
    args = parser.parse_args(argv)
    if args.matrix:
        for cell, gap in sorted(matrix().items(), key=lambda item: tuple(part or "" for part in item[0])):
            print(label(cell) + (" (accepted gap)" if gap else ""))
        return 0
    if not (args.revision and args.evidence):
        parser.error("--revision and --evidence are required")
    problem = revision_problem(args.revision)
    if problem:
        parser.error(problem)
    if args.record and args.record.exists():
        parser.error(f"--record {args.record} already exists")
    record = qualify(args.evidence.resolve(), args.revision)
    for row in record["cells"]:
        print(json.dumps(row, sort_keys=True))
    for entry in record["refused"]:
        print(json.dumps(dict(refused=entry), sort_keys=True))
    if args.record:
        with args.record.open("x", encoding="utf-8") as output:
            json.dump(record, output, indent=2, sort_keys=True)
            output.write("\n")
    print(summary(record))
    return 0 if record["verdict"] == "QUALIFIED" else 1


if __name__ == "__main__":
    sys.exit(main())
