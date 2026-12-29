"""Integration gate for the policy 1 node suite.

Joins the historical vector inventory with tests from both implementations,
the measured storage, network, historical and cross-check suites, the
activation refusal of the default network and the open qualification
evidence. Two generated files record the result:

* manifest.json: test-only selectors, source revisions, recipes, the size and
  SHA-256 of every input, expected public IDs and decisions, and the pins of
  the existing prepared trace manifest (which stays immutable).
* coverage.json: coverage by suite and case, joined suites, benchmark
  inputs for the measurement gates, accounted discrepancies and the missing
  qualification evidence. Every gate without a measured result stays open.

Modes (run from reference/py with PYTHONPATH=../.. and the pinned interpreter):

    python -B check_node_suite.py            regenerate in memory and compare
    python -B check_node_suite.py --write    rewrite both files
    python -B check_node_suite.py --emit     print the independent vector values
    python -B check_node_suite.py --run      also run the Python node suites

--run executes each node test module under reference/py/tests in its own interpreter and
requires each to run exactly its inventoried test count with no skip, error or
failure. A skipped test cannot satisfy a gate, so it is reported as blocked.
Nothing here reads a private choice, signing secret or generated prompt.
"""
import argparse
import ast
import json
import os
import re
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
from pathlib import Path

if __package__:
    from .nacre_ref import staging
    from .nacre_ref.consensus import Pending
    from .nacre_ref.model import Config, Model, PRODUCTION
    from .nacre_ref.nbe import H, NONE, V1, seq, string, u8, u32, u64
    from .nacre_ref.network import Network, PREPARED_FORMATS, TINY_GENESIS, format_versions
    from .nacre_ref.scorer import Work
else:
    from nacre_ref import staging
    from nacre_ref.consensus import Pending
    from nacre_ref.model import Config, Model, PRODUCTION
    from nacre_ref.nbe import H, NONE, V1, seq, string, u8, u32, u64
    from nacre_ref.network import Network, PREPARED_FORMATS, TINY_GENESIS, format_versions
    from nacre_ref.scorer import Work

ROOT = Path(__file__).resolve().parents[2]
V = ROOT / "reference" / "traces-node"
MANIFEST = V / "manifest.json"
COVERAGE = V / "coverage.json"
GENERATED = ("manifest.json", "coverage.json")
NODE_TESTS = "crates/nacre-order/src/node/tests/suite"
PY_TESTS = "reference/py/tests"
SIDECAR_TESTS = "sidecar/test"
SPEC_REFS = "03:777-845, 06:2026-2130, 10:556-618, 15:549-583,655-679"

# Test groups in the order used by the recorded coverage inventory: file name stem, title.
GROUPS = (
    ("transport_framing", "transport framing"), ("proof_advertisements", "proof advertisements"),
    ("resumable_input", "resumable input"), ("reservations", "reservation interface"),
    ("profile_resolver", "profile resolver"), ("proposal_closure", "proposal closure"), ("catalog", "catalog"),
    ("training", "training"), ("transaction_grammar", "transaction grammar"), ("header_framing", "header framing"),
    ("training_window", "training window"), ("deterministic_price", "deterministic price"),
    ("enrollment_growth", "enrollment and growth"), ("transition_selection", "transition selection"),
    ("package_ranges", "package ranges"), ("row_codec", "row codec"), ("commitments", "commitments"),
    ("history_verification", "history verification"), ("causal_replay", "causal replay"),
    ("statistics", "statistics"), ("credited_decision", "credited decision"), ("migration", "migration"),
    ("funding", "funding"), ("budgets", "budgets"), ("private_sample", "private sample"),
    ("private_persistence", "private persistence"), ("checked_landing", "checked landing"),
    ("indexed_proofs", "indexed proofs"), ("public_adjudication", "public adjudication"),
    ("compact_preflight", "compact preflight"), ("sibling_stream", "sibling stream"),
    ("sibling_prefix", "sibling prefix and charge"), ("observations", "observations"), ("window_close", "close"),
    ("fork_repair", "fork repair"), ("recovery", "recovery"), ("producer_columns", "producer columns"),
    ("templates", "templates"), ("settlement_proofs", "settlement proofs"), ("network_grammar", "network grammar"),
    ("pages", "pages"), ("partial_verification", "partial verification"), ("node_reads", "node reads"),
    ("interface_owners", "interface owners"), ("interface_inventory", "interface inventory"),
    ("stage_measurements", "stage and score measurements"), ("alternate_winners", "nested and alternate winners"),
    ("startup_reads", "startup and reads"), ("isolated_profile", "profile"), ("pool_draw", "Pool and Draw"),
    ("signing", "signing"), ("framing", "framing"), ("selection", "selection"), ("row_wire", "row codec"),
    ("ordered_commitments", "commitments"), ("job_execution", "job execution"), ("arithmetic", "arithmetic"),
    ("costs", "costs"), ("regular_funding", "regular and funding"), ("forward_sampling", "forward sampling"),
    ("settlement", "settlement"), ("proof", "proof"), ("collection_input", "collection input"),
    ("collection_result", "collection result"), ("history", "history"), ("rollback", "rollback"),
    ("serving", "serving"), ("production", "production"), ("wire_vectors", "wire vectors"),
    ("arithmetic_vectors", "arithmetic vectors"), ("price_vectors", "price vectors"),
    ("clock_vectors", "clock vectors"), ("transition_history", "test history"), ("landings", "landings"),
    ("faults", "faults"), ("rust_reader", "Rust reader"), ("independent_reader", "independent reader"),
    ("job_families", "family to node"), ("replay_parity", "two-way replay"),
    ("integration_gate", "integration gate"),
)
# Additional files whose names do not follow the suite pattern.
EXTRA_FILES = {
    "transition_history": ["reference/py/make_node_transitions.py"],
    "landings": ["reference/py/node_landings.py"],
    "faults": ["reference/py/node_forks.py"],
    "rust_reader": ["crates/nacre-replay/tests/node_vectors.rs"],
    "independent_reader": ["reference/py/check_node_trace.py"],
    "job_families": ["reference/py/cross_node_jobs.py"],
    "replay_parity": ["reference/py/cross_node_blocks.py"],
    "integration_gate": ["reference/py/check_node_suite.py"],
    "header_framing": ["crates/nacre-order/src/log/header_framing.rs"],
    "interface_inventory": ["crates/nacre/src/local/schema/wire/interface_inventory.rs"],
}
# Additional tests in shared suites.
SHARED_TESTS = {
    "transaction_grammar": {"crates/nacre-ledger/tests/journal/blocks.rs": {
        "policy_one_transaction_versions_signing_and_receipt",
        "policy_one_compact_filing_frames_only_and_requires_first_master",
    }},
    "collection_result": {"reference/py/tests/test_node_collection_input.py": {
        "CompactCollection.test_both_bills_and_both_credit_leaves_are_preflighted",
        "CompactCollection.test_generated_collection_waits_on_missing_input_and_nested_capacity",
        "CompactCollection.test_collection_spends_full_debit_before_new_lock_and_survives_reorg",
        "CompactCollection.test_prefix_authority_and_bindings_precede_either_score",
    }},
}

# Vector cases. "kind" separates mined and validated blocks from wire recipes,
# arithmetic-only columns and simulated clocks. "expected" lists RFC 6901
# pointers whose public values are pinned in the manifest.
CASES = (
    dict(name="wire", groups=["wire_vectors"], kind="wire recipe", source="78ac284",
         recipe="reference/traces-node/wire/recipe.py",
         expected={"pins.json": ["/parameters/prepared_default", "/parameters/prepared_tiny",
                                    "/parameters/active_default", "/parameters/active_tiny",
                                    "/empty_body/legacy", "/empty_body/active"]}),
    dict(name="arithmetic", groups=["arithmetic_vectors"], kind="arithmetic only, simulated demand clock",
         source="78ac284", recipe="reference/py/tests/test_node_arithmetic_vectors.py",
         expected={"statistics.jsonl": ["/0/name", "/0/expected/bands/0/9"],
                   "settlement.json": ["/cells_per_tick", "/peak_effects/height",
                                       "/peak_effects/unlock"]}),
    dict(name="prices", groups=["price_vectors"], kind="arithmetic and measured reads", source="inactive policy-1 draft",
         recipe="reference/py/tests/test_node_price_vectors.py",
         expected={"prices.json": ["/launch_first/regular_work", "/launch_first/build_work",
                               "/launch_first/check_work", "/launch_first/retrieval_check_pair",
                               "/upper/build_work", "/upper/work_slots", "/compact_filing/equality_units",
                               "/compact_filing/mismatch_units", "/retained_digest"]}),
    dict(name="clock", groups=["clock_vectors"], kind="simulated clock and controller", source="dc521d2",
         recipe="reference/py/tests/test_node_clock_vectors.py",
         expected={"clock.json": ["/test_only", "/switch/activation", "/replacement/first_different_update",
                               "/replacement/first_different_start", "/replacement/first_different_landing"]}),
    dict(name="columns", groups=["commitments"], kind="synthetic column recipe", source="recipe.py",
         recipe="reference/traces-node/columns/recipe.py", expected={}),
    dict(name="transitions", groups=["transition_history"], kind="mined and validated, fixture SHA-256 checkpoint funding",
         source="e0b34f58dd591132b63cb159c1d3528b69bc9303ff51c9dee6647da7186e5f14",
         recipe="reference/py/make_node_transitions.py",
         expected={"history.json": ["/genesis", "/default_genesis", "/first/block",
                                    "/cases/prepared/post/block", "/cases/prepared/review/checked_visits",
                                    "/cases/prepared/lock/block", "/cases/prepared/active/block",
                                    "/cases/prepared/rejected/block", "/cases/prepared/zero_scale/block",
                                    "/cases/drift/failed/block", "/report_sha256"]}),
    dict(name="landings", groups=["landings"], kind="mined and validated; simulated-retrieval is arithmetic only",
         source="e5eaad86", recipe="reference/py/node_landings.py",
         expected={"funded/expected.json": ["/block", "/draw", "/item_root", "/state", "/rows",
                                            "/delivery_mode", "/gain", "/work"],
                   "zero-bond/expected.json": ["/block", "/draw", "/item_root", "/state", "/rows",
                                               "/delivery_mode", "/gain", "/work"]}),
    dict(name="forks", groups=["faults"], kind="re-signed alternatives on fixture SHA-256 work, simulated clock",
         source="e5eaad86", recipe="reference/py/node_forks.py",
         expected={"forks.json": ["/blocks/honest/id", "/blocks/honest/item_root", "/blocks/thinking/id",
                                  "/blocks/first-value/id", "/sampled_detection/verdict/reason",
                                  "/later_public_proof/verdict/reason", "/missing_suffix/complete",
                                  "/cut_raise/selected", "/switch_rollback/pin_kept", "/work"]}),
)

# Joined suites with the commands that exercise them on this revision.
SUITES = (
    dict(name="network sweep", groups=["transport_framing", "proof_advertisements", "resumable_input", "network_grammar", "pages", "partial_verification", "serving"],
         commands=["cargo test --locked --offline -p nacre-order --lib suite::transport_framing",
                   "cargo test --locked --offline -p nacre-order --lib suite::proof_advertisements",
                   "cargo test --locked --offline -p nacre-order --lib suite::resumable_input",
                   "cargo test --locked --offline -p nacre-order --lib network_grammar",
                   "python -B -m unittest tests.test_node_transport_framing tests.test_node_proof_advertisements tests.test_node_resumable_input "
                   "tests.test_node_serving",
                   "NACRE_PROOF_ADVERTISEMENT_VECTORS=<dir> NACRE_NETWORK_GRAMMAR_VECTORS=<file> cargo test --locked --offline -p nacre-order "
                   "--lib -- --exact node::coordinator::tests::suite::f2::proof_floors_from_authenticated_paths "
                   "node::coordinator::tests::network_grammar::active_wire_matches_node_and_bare_corpus",
                   "node test/node-transport-framing.test.js; node test/node-proof-advertisements.test.js <dir>; "
                   "node test/node-network-grammar.test.js <file>; the same three under node_modules/bare/bin/bare"]),
    dict(name="measured storage", groups=["reservations", "stage_measurements", "alternate_winners", "startup_reads", "price_vectors", "private_persistence", "recovery"],
         commands=["cargo test --locked --offline -p nacre-order --lib suite::startup_reads",
                   "cargo test --locked --offline -p nacre-order --lib tests::price_vectors",
                   "python -B -m unittest tests.test_node_price_vectors"]),
    dict(name="historical suites", groups=["rust_reader", "proposal_closure", "isolated_profile"],
         commands=["python -B make_traces.py --check", "python -B check_traces.py",
                   "cargo test --locked --offline -p nacre-replay --test node_vectors",
                   "python -B make_node_transitions.py --check"]),
    dict(name="cross-checks", groups=["job_families", "replay_parity", "independent_reader", "commitments", "wire_vectors", "private_sample"],
         commands=["cargo test --locked --offline -p nacre-order --lib suite::replay_parity",
                   "cargo test --locked --offline -p nacre-order --lib suite::independent_reader",
                   "python -B -m unittest tests.test_node_commitments tests.test_node_wire_vectors tests.test_node_independent_reader"]),
    dict(name="activation refusal", groups=["integration_gate", "profile_resolver", "proposal_closure", "transition_history"],
         commands=["cargo test --locked --offline -p nacre-order --lib suite::integration_gate",
                   "python -B check_node_suite.py"]),
)

# Inputs for the timed and measured gates. The values are reproduced by
# both readers; none of them is a measurement.
LAUNCH_TIMING = dict(machines=["16 GB laptop with 8 GB consumer GPU", "16 GB Apple silicon", "GB10"],
                     cold_replays=5, limit_s=480, measured=None)
QUALIFICATION = (
    ("approved-report", "10:584-592, plan Q10",
     "No approved measurement report or evidence ID exists; the test report and its pins are isolated."),
    ("confirmed-roster", "10:569-581",
     "Intersection of passing family IDs and fresh confirmation of the exact set with repriced weights."),
    ("private-pilot", "15:549-583",
     "15 private pilot in shadow with every family jointly, no payment or ledger effect."),
    ("independent-testnet", "10:569-581, 15:549-583", "Independent testnet runs under load."),
    ("unseen-and-transfer-review", "15:655-679",
     "Independent origin, provenance, exclusion and transfer review on sealed unseen panels."),
    ("power-and-selection", "15:657-666", "At least 10000 attempts per condition with preregistered limits."),
    ("cold-replay-480s", "03:866-880", "Five cold worst-admissible full replays per machine within 480 s."),
    ("warm-scoring-120s", "03:847-865", "1,000,000 scored targets within 120 s on the GB10, five warm passes."),
    ("production-and-propagation", "06:2256-2264", "Real production and propagation budgets at reported loads."),
    ("archive-backlog", "06:2256-2264, 03:881", "Backlog and recovery matrix as a separate pass/fail run."),
    ("evidence-response-2400s", "plan exit, 06:2026-2130", "2400 s evidence response tests through descendant 24."),
    ("generated-family-differential", "15:367-412",
     "Offline generated-family differential results consumed by the node (job_families group)."),
    ("activation-under-10", "10:556-618",
     "Ordinary proposal, review, signaling, lock, delay and successful activation on a real network."),
    ("authorized-freeze", "plan exit",
     "A freeze binding report bytes, definition, roster, profile and table pins, regenerating both network "
     "vectors as a unit."),
)
# Rust/Python disagreements found by the joined suites, with root cause and
# the exact change. The Rust integration test requires this list to
# match the source state, so a fixed or new discrepancy cannot go unnoticed.
DISCREPANCIES = ()


def text(path):
    return path.read_text(encoding="utf-8")


def rel(path):
    return path.relative_to(ROOT).as_posix()


def digest(path):
    with path.open("rb") as handle:
        return sha256(handle.read()).hexdigest()


def inventory():
    """Every vector file except the two generated ones, in byte order of paths."""
    files = []
    for path in sorted(V.rglob("*")):
        if not path.is_file():
            continue
        name = path.relative_to(V).as_posix()
        if name in GENERATED:
            continue
        if "__pycache__" in path.parts or path.name == ".DS_Store":
            raise SystemExit(f"stray local file in vectors: {name}")
        files.append(dict(path=name, bytes=path.stat().st_size, sha256=digest(path)))
    return sorted(files, key=lambda row: row["path"].encode())


def pins():
    """Tracked vector checksums from README tables, SHA256SUMS and inline literals."""
    found = []
    for readme in sorted(V.glob("*/README.md")):
        base = readme.parent
        body = text(readme)
        for target, value in re.findall(r"\[[^\]]+\]\(([^)#]+)\)\s*\|\s*`([0-9a-f]{64})`", body):
            found.append((base / target, value, rel(readme)))
        for target, value in re.findall(r"SHA-256 of `([^`]+)` is\s*`([0-9a-f]{64})`", body):
            found.append((base / target, value, rel(readme)))
    for sums in sorted(V.glob("*/SHA256SUMS")):
        for line in text(sums).splitlines():
            value, target = line.split("  ", 1)
            found.append((sums.parent / target, value, rel(sums)))
    history = json.loads(text(V / "transitions" / "history.json"))
    found.append((V / "transitions" / "report.txt", history["report_sha256"],
                  "reference/traces-node/transitions/history.json"))
    result = {}
    for path, value, source in found:
        name = path.resolve().relative_to(V).as_posix()
        result.setdefault(name, []).append([value, source])
    return result


def immutable():
    """Read the existing prepared trace manifest without rewriting it."""
    rows = []
    traces = ROOT / "spec" / "traces"
    for path in [traces / "SHA256SUMS", traces / "SOURCE_REVISION",
                 *sorted(traces.glob("archive/*/SHA256SUMS")), *sorted(traces.glob("archive/*/SOURCE_REVISION"))]:
        rows.append(dict(path=rel(path), sha256=digest(path)))
    return sorted(rows, key=lambda row: row["path"].encode())


def load(path):
    raw = text(path)
    if path.suffix == ".jsonl":
        return [json.loads(line) for line in raw.splitlines()]
    return json.loads(raw)


def pointer(value, location):
    if location == "":
        return value
    for token in location[1:].split("/"):
        token = token.replace("~1", "/").replace("~0", "~")
        value = value[int(token)] if isinstance(value, list) else value[token]
    return value


def readers(case):
    """Rust and Python files that read this vector directory."""
    pattern = re.compile(r"traces-node[\"']?\s*(?:/|[\"']\s*/\s*[\"'])\s*" + re.escape(case) + r"\b")
    found = set()
    for path in [*ROOT.glob("crates/*/src/**/*.rs"), *ROOT.glob("crates/*/tests/**/*.rs"),
                 *ROOT.glob("reference/py/**/*.py")]:
        if "target" in path.relative_to(ROOT).parts or path == Path(__file__).resolve():
            continue
        if pattern.search(text(path)):
            found.add(rel(path))
    if case == "transitions":
        found.update(rel(p) for p in ROOT.glob("reference/py/**/*.py")
                     if "NODE_TRANSITIONS" in text(p) and p != Path(__file__).resolve())
    return sorted(found)


def selectors():
    history = load(V / "transitions" / "history.json")
    wire = load(V / "wire" / "pins.json")
    report = (V / "transitions" / "report.txt").read_bytes()
    successor = (V / "transitions" / "successor.txt").read_bytes()
    return dict(
        test_only=True, approved=False, test_network=4,
        test_genesis=history["genesis"], default_genesis=history["default_genesis"],
        parameters=wire["parameters"],
        report=dict(sha256=sha256(report).hexdigest(), upgrade_spec=H("upgrade-spec", report).hex()),
        successor=dict(sha256=sha256(successor).hexdigest(), upgrade_spec=H("upgrade-spec", successor).hex()),
        note="Isolated tiny network 4 pins. The default network has a different genesis and no approval.")


def manifest():
    files = inventory()
    known = {row["path"]: row for row in files}
    pinned = pins()
    for name, values in pinned.items():
        row = known.get(name)
        if row is None:
            raise SystemExit(f"pinned vector file is missing: {name}")
        for value, source in values:
            if value != row["sha256"]:
                raise SystemExit(f"{name}: {source} pins {value}, file has {row['sha256']}")
    cases = []
    for case in CASES:
        directory = V / case["name"]
        expected = []
        for name, locations in case["expected"].items():
            data = load(directory / name)
            for location in locations:
                expected.append([f"{case['name']}/{name}", location, pointer(data, location)])
        members = [row["path"] for row in files if row["path"].startswith(case["name"] + "/")]
        cases.append(dict(name=case["name"], groups=case["groups"], kind=case["kind"], source=case["source"],
                          recipe=case["recipe"], files=members,
                          pinned=[path for path in members if path in pinned],
                          expected=expected, readers=readers(case["name"])))
    covered = {path for case in cases for path in case["files"]}
    loose = [row["path"] for row in files if row["path"] not in covered]
    if loose:
        raise SystemExit(f"vector files outside every case: {loose}")
    return dict(version=1, group="integration_gate", spec=SPEC_REFS, selectors=selectors(), cases=cases, inputs=files,
                immutable=immutable(),
                rules=["Existing spec/traces manifests are pinned, never rewritten.",
                       "Arithmetic-only columns and simulated clocks are marked in each case kind.",
                       "No signing secret, private choice, generated prompt, checker key or scripted reply."])


def rust_tests(path):
    """Test functions in source order, with ignored ones marked."""
    lines = text(path).splitlines()
    tests = []
    for i, line in enumerate(lines):
        if line.strip() != "#[test]":
            continue
        ignored = False
        for follow in lines[i + 1:]:
            stripped = follow.strip()
            if stripped.startswith("#["):
                ignored |= stripped.startswith("#[ignore")
                continue
            name = re.search(r"\bfn\s+(\w+)", stripped)
            if name is None:
                raise SystemExit(f"{rel(path)}:{i + 1}: test attribute without fn")
            tests.append(name.group(1) + (" (ignored)" if ignored else ""))
            break
    return tests


def declarations():
    """Files compiled through #[path] modules or include!, resolved from the declaring file."""
    declared = {}
    for path in [*ROOT.glob("crates/*/src/**/*.rs"), *ROOT.glob("crates/*/tests/**/*.rs")]:
        for target in re.findall(r"#\[path\s*=\s*\"([^\"]+)\"\]|include!\(\"([^\"]+)\"\)", text(path)):
            target = target[0] or target[1]
            resolved = os.path.normpath(path.parent / target)
            declared.setdefault(Path(resolved).relative_to(ROOT).as_posix(), []).append(rel(path))
    return declared


def python_tests(path):
    tree = ast.parse(text(path))
    names = []
    for node in tree.body:
        if isinstance(node, ast.ClassDef):
            for item in node.body:
                if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)) and item.name.startswith("test"):
                    names.append(f"{node.name}.{item.name}")
    return names


def group_files(group):
    paths = [ROOT / NODE_TESTS / f"{group}.rs", ROOT / PY_TESTS / f"test_node_{group}.py",
             ROOT / SIDECAR_TESTS / f"node-{group.replace('_', '-')}.test.js"]
    paths += [p for p in ROOT.glob(f"crates/*/tests/**/node_{group}.rs")]
    paths += [ROOT / extra for extra in EXTRA_FILES.get(group, ())]
    paths += [ROOT / shared for shared in SHARED_TESTS.get(group, ())]
    return sorted({p for p in paths if p.is_file()}, key=lambda p: rel(p).encode())


def describe(path, declared, selected_tests=None):
    name = rel(path)
    row = dict(path=name)
    if path.suffix == ".rs":
        row["tests"] = rust_tests(path)
        parts = name.split("/")
        if len(parts) == 4 and parts[0] == "crates" and parts[2] == "tests":
            row["compiled"] = "integration test"
        else:
            row["compiled"] = sorted(declared.get(name, []))
    elif path.name.startswith("test_") and path.suffix == ".py":
        row["tests"] = python_tests(path)
    elif path.suffix == ".js":
        row["tests"] = ["script"]
    else:
        row["tests"] = []
    if selected_tests is not None:
        row["tests"] = [test for test in row["tests"] if test.removesuffix(" (ignored)") in selected_tests]
    return row


def coverage(manifest_data):
    declared = declarations()
    groups, seen = [], set()
    for group, title in GROUPS:
        shared = SHARED_TESTS.get(group, {})
        files = [describe(p, declared, shared.get(rel(p))) for p in group_files(group)]
        seen.update(row["path"] for row in files)
        tested = sum(len(row["tests"]) for row in files)
        groups.append(dict(group=group, title=title, files=files,
                          status="tests present" if tested else "no tests on this revision; gate open"))
    extra = []
    for path in sorted([*(ROOT / NODE_TESTS).glob("*.rs"), *(ROOT / PY_TESTS).glob("test_node_*.py"),
                        *(ROOT / SIDECAR_TESTS).glob("node-*.test.js")], key=lambda p: rel(p).encode()):
        if rel(path) not in seen:
            extra.append(describe(path, declared))
    unreached = [row["path"] for group in groups for row in group["files"]
                 if row.get("compiled") == []] + [row["path"] for row in extra if row.get("compiled") == []]
    if unreached:
        raise SystemExit(f"test files that no crate compiles: {unreached}")
    ignored = sorted(f"{row['path']}::{name}" for group in groups for row in group["files"]
                     for name in row["tests"] if name.endswith(" (ignored)"))
    cases = [dict(case=c["name"], groups=c["groups"], kind=c["kind"], readers=c["readers"],
                  rust=[r for r in c["readers"] if r.endswith(".rs")],
                  python=[r for r in c["readers"] if r.endswith(".py")],
                  status="read by both implementations" if any(r.endswith(".rs") for r in c["readers"])
                  and any(r.endswith(".py") for r in c["readers"]) else "single reader; differential gate open")
             for c in manifest_data["cases"]]
    return dict(
        version=1, group="integration_gate", spec=SPEC_REFS, groups=groups, extra=extra, ignored=ignored, cases=cases,
        suites=[dict(s) for s in SUITES], benchmarks=benchmarks(),
        discrepancies=[{k: v for k, v in d.items() if k != "marker"} for d in DISCREPANCIES],
        qualification=[dict(id=i, spec=s, needed=n, status="open", evidence=None) for i, s, n in QUALIFICATION],
        gates=[
            dict(gate="activation", status="closed by rule",
                 reason="No approved report; the normal binary refuses every exam bridge (10:569-592)."),
            dict(gate="answer credit at genesis", status="refused", reason="06:2384-2434, profile_resolver"),
            dict(gate="measurement", status="open", reason="No timed run on the three named machines."),
            dict(gate="qualification", status="open", reason="Every qualification row above lacks evidence."),
            dict(gate="local differential", status="open until --run and the Rust suite pass",
                 reason="Run results are local; they never close a measured gate."),
        ])


def benchmarks():
    """Measurement-gate inputs, recomputed from the scorer arithmetic without Rust."""
    unit = 1 << 30
    launch = Work(Model(PRODUCTION))
    wider = Work(Model(PRODUCTION.grow(0, None, 768)))
    all_768 = Model(Config(h=768))
    panel = sum(launch.panel().values())
    wider_panel = sum(wider.panel().values())
    service = launch.cold + launch.prefix(32767)
    wider_service = wider.cold + wider.prefix(32767)
    # 10:556-567 boundary: worst panels and services of the launch and the
    # MTP F=11264 layouts are spec literals; only the sums are derived here.
    small, wide = (131437182843904, 16339945549728), (140367509847040, 25270272552864)
    d = 16983
    w = small[0] + wide[0] + d * unit
    prices = load(V / "prices" / "prices.json")
    return dict(
        units="raw work units unless named bytes",
        launch=dict(position_1=launch.position(1), load_and_manifest=launch.cold, worst_panel=panel,
                    service_32767=service, warm_charge_4000x251=4000 * launch.prefix(251),
                    two_panels_4095_positions=2 * panel + 4095 * unit,
                    four_panels_4096_positions=4 * panel + 4096 * unit,
                    five_panels_4096_positions=5 * panel + 4096 * unit,
                    five_pass_headroom=720000000000000 - (5 * panel + 4096 * unit)),
        wider_residual=dict(worst_panel=wider_panel, service_32767=wider_service,
                            launch_and_child_1212_positions=panel + wider_panel + 1212 * unit,
                            forward_reserve=2 * wider_panel + unit + wider_service),
        all_768=dict(parameters=all_768.size, worst_panel=sum(Work(all_768).panel().values())),
        migration_boundary=dict(positions=d, attempt=w,
                                loss_forward=w + 2 * small[0] + unit + small[1],
                                success_forward=w + 2 * wide[0] + unit + wide[1], arithmetic_only=True),
        policy1_launch=dict(source="prices/prices.json /launch_first",
                            regular_work=prices["launch_first"]["regular_work"],
                            build_work=prices["launch_first"]["build_work"],
                            check_work=prices["launch_first"]["check_work"],
                            row_bytes=prices["launch_first"]["row_bytes"],
                            package_bytes=prices["launch_first"]["package_bytes"]),
        timing=dict(cold_replay=LAUNCH_TIMING,
                    warm_scoring=dict(targets=1000000, sequences=4000, length=251, limit_s=120,
                                      warm_passes=5, machine="GB10", measured=None)),
    )


def check_refusal():
    """The default network cannot reach an exam bridge or the isolated test definition."""
    net = Network()
    history = load(V / "transitions" / "history.json")
    if net._test_profile is not None or net.id.hex() != TINY_GENESIS:
        raise SystemExit("default network carries test approvals or a different genesis")
    prior = next(bytes.fromhex(r["nbe"]) for r in net.trace["objects"] if r["type"] == "RuleSet")
    old = {k: prior[34 + 32 * i:66 + 32 * i] for i, k in enumerate(staging.DIRECT)}
    if old[42] != PREPARED_FORMATS:
        raise SystemExit("default network Formats")
    # The isolated successor shares the test definition's Formats.
    successor, = (bytes.fromhex(o["nbe"]) for o in history["active_objects"]
                  if o["kind"] == 41 and bytes.fromhex(o["nbe"])[-33] == 1)
    test_formats = successor[34 + 32:66 + 32]
    try:
        format_versions(test_formats, net)
    except Pending as error:
        refused_definition = str(error)
    else:
        raise SystemExit("default network accepts the isolated test definition")
    report = (V / "transitions" / "report.txt").read_bytes()
    spec = H("upgrade-spec", b"X3 unapproved bridge difference\n")
    direct = dict(old) | {43: spec, 30: H("exam-pool", b"X3 unapproved pool")}
    bridge = H("exam-bridge", V1 + net.rules + direct[30] + H("upgrade-spec", report) + u8(1) + u8(1))
    rules = V1 + net.rules + b"".join(direct[k] for k in staging.DIRECT) + u8(1) + bridge
    rules_id = H("rules", rules)
    proposal = (V1 + u8(0) + string("x3") + spec + net.rules + rules_id + NONE
                + seq(sorted({rules_id, bridge, *direct.values()})) + u8(1) + u64(4033) + u64(6049) + u32(1))
    try:
        staging._roots(proposal, net.rules, prior, lambda key: rules, net, None)
    except ValueError as error:
        refused_bridge = str(error)
    else:
        raise SystemExit("default network admitted an unapproved exam bridge")
    if "no approved answer credit activation" not in refused_bridge:
        raise SystemExit(f"unexpected bridge refusal: {refused_bridge}")
    # Only test modules, trace producers and the reference checker attach test pins.
    callers = sorted(rel(p) for p in ROOT.glob("reference/py/**/*.py")
                     if "_for_profile_tests" in text(p) and p != Path(__file__).resolve())
    allowed = {"reference/py/nacre_ref/network.py", "reference/py/check_node_trace.py",
               "reference/py/make_node_transitions.py"}
    runtime = [c for c in callers if c not in allowed and not c.startswith(PY_TESTS + "/")]
    if runtime:
        raise SystemExit(f"test approvals reachable from runtime modules: {runtime}")
    return dict(default_genesis=net.id.hex(), bridge=refused_bridge, isolated_definition=refused_definition,
                test_profile_callers=callers)


SECRET_FIELDS = re.compile(r"\"(secret|private_key|signing_key|seed_key|solution|scripted|checker_key|"
                           r"hidden_input|prompt)\"\s*:")


def check_secrets():
    hits = []
    for path in sorted(V.rglob("*.json*")):
        if path.name in GENERATED:
            continue
        if SECRET_FIELDS.search(text(path) if path.suffix != ".gz" else ""):
            hits.append(path.relative_to(V).as_posix())
    if hits:
        raise SystemExit(f"secret-like fields in vectors: {hits}")


def check_discrepancies():
    for row in DISCREPANCIES:
        present = row["marker"] in text(ROOT / row["file"])
        if not present:
            raise SystemExit(f"{row['id']} no longer reproduces; drop it from DISCREPANCIES and --write")
        for name in row["documents"]:
            live, frozen = ROOT / "spec" / name, ROOT / "spec" / "frozen" / "d24" / name
            if live.read_bytes() == frozen.read_bytes():
                raise SystemExit(f"{row['id']}: {name} draft equals its frozen copy")


def render(data):
    return (json.dumps(data, indent=1, ensure_ascii=True) + "\n").encode()


def generate():
    m = manifest()
    return render(m), render(coverage(m))


def compare(path, fresh):
    current = path.read_bytes() if path.exists() else b""
    if current == fresh:
        return None
    old, new = current.decode().splitlines(), fresh.decode().splitlines()
    for i, (a, b) in enumerate(zip(old, new)):
        if a != b:
            return f"{rel(path)} line {i + 1}: committed {a.strip()!r}, regenerated {b.strip()!r}"
    return f"{rel(path)}: committed {len(old)} lines, regenerated {len(new)}"


def run_module(module, python, env):
    start = time.monotonic()
    done = subprocess.run([python, "-B", "-m", "unittest", f"tests.{module}"], cwd=ROOT / "reference" / "py",
                          env=env, capture_output=True, text=True)
    tail = done.stderr.strip().splitlines()
    ran = next((int(m.group(1)) for line in tail if (m := re.match(r"Ran (\d+) tests?", line))), 0)
    skipped = sum(int(n) for n in re.findall(r"skipped=(\d+)", tail[-1] if tail else ""))
    return dict(module=module, ran=ran, skipped=skipped, ok=done.returncode == 0,
                seconds=round(time.monotonic() - start, 1), last=tail[-1] if tail else "",
                stdout=done.stdout.strip().splitlines()[-20:],
                errors=[line for line in tail if line.startswith(("FAIL:", "ERROR:", "skipped"))][:20])


def run(coverage_data, jobs, only):
    tests_by_module = {}
    group_files = [row for group in coverage_data["groups"] for row in group["files"]]
    for row in [*group_files, *coverage_data["extra"]]:
        if row["path"].startswith(PY_TESTS + "/"):
            tests_by_module.setdefault(Path(row["path"]).stem, set()).update(row["tests"])
    modules = [m for m in sorted(tests_by_module) if not only or m in only]
    env = dict(os.environ, PYTHONPATH=str(ROOT))
    with ThreadPoolExecutor(max_workers=jobs) as pool:
        results = list(pool.map(lambda m: run_module(m, sys.executable, env), modules))
    failures = []
    for row in results:
        row["expected"] = len(tests_by_module[row["module"]])
        state = "ok" if row["ok"] and row["ran"] == row["expected"] and not row["skipped"] else (
            "blocked (skipped)" if row["ok"] and row["skipped"] else "FAILED")
        row["state"] = state
        if state != "ok":
            failures.append(row["module"])
        print(f"{row['module']}: {state}, ran {row['ran']}/{row['expected']}, skipped {row['skipped']}, "
              f"{row['seconds']} s", flush=True)
    return results, failures


def emit():
    m = manifest()
    return dict(inputs={row["path"]: row["sha256"] for row in m["inputs"]}, benchmarks=benchmarks(),
                refusal=check_refusal(), selectors=m["selectors"])


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--write", action="store_true", help="rewrite manifest.json and coverage.json")
    mode.add_argument("--emit", action="store_true", help="print independently computed values as JSON")
    parser.add_argument("--run", action="store_true", help="also run the Python node suites")
    parser.add_argument("--jobs", type=int, default=4)
    parser.add_argument("--results", type=Path, help="write --run results as JSON")
    parser.add_argument("modules", nargs="*", help="limit --run to these test modules")
    args = parser.parse_args()
    if args.emit:
        sys.stdout.write(json.dumps(emit(), sort_keys=True) + "\n")
        return
    check_secrets()
    check_discrepancies()
    refusal = check_refusal()
    fresh_manifest, fresh_coverage = generate()
    if args.write:
        MANIFEST.write_bytes(fresh_manifest)
        COVERAGE.write_bytes(fresh_coverage)
    else:
        problems = [p for p in (compare(MANIFEST, fresh_manifest), compare(COVERAGE, fresh_coverage)) if p]
        if problems:
            raise SystemExit("\n".join(problems))
    cov = json.loads(fresh_coverage)
    groups = cov["groups"]
    print(f"vectors: {len(json.loads(fresh_manifest)['inputs'])} inputs pinned; "
          f"groups with tests {sum(g['status'] == 'tests present' for g in groups)}/{len(groups)}; "
          f"accounted discrepancies {len(cov['discrepancies'])}; "
          f"open qualification rows {len(cov['qualification'])}")
    print(f"refusal: {refusal['bridge']}; isolated definition: {refusal['isolated_definition']}")
    if args.run:
        results, failures = run(cov, args.jobs, set(args.modules))
        if args.results:
            args.results.write_text(json.dumps(results, indent=1) + "\n")
        if failures:
            raise SystemExit(f"Python suites not passing: {failures}")


if __name__ == "__main__":
    main()
