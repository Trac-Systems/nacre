"""Run kit for the unpaid safety transfer and fitting audit (docs/protocol/safety/transfer.md).

The kit drives the offline model runtime (`nacre-audit`, crates/nacre-audit) on one fixed checkpoint at a
time, checks every recorded generated history through the reference harness's own adapter contract
(`safety_audit.generated_arm`), assembles run.json, scores it with the reference command and applies the
completeness gate. It also renders the training corpus for the trained checkpoint from recorded draws, in the
format of the existing trainer (tools/trainer). It holds no audit material and opens no socket: an audit
hook refuses every socket event in this process, and the runtime has no network code path.

Usage: python -B tools/safety-audit/kit.py COMMAND ... (see --help of each command and tools/safety-audit/README.md).
Exit status: 0 done, 1 refused or blocked, 2 usage, 3 time limit reached (rerun the same command to resume),
4 memory limit exceeded.
"""
import argparse
import io
import json
import os
import struct
import subprocess
import sys
from contextlib import redirect_stdout
from dataclasses import asdict
from hashlib import sha256
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from reference.py.nacre_ref import safety, safety_audit as audit  # noqa: E402
from reference.py.nacre_ref.guards import pinned_decoder  # noqa: E402
from reference.py.nacre_ref.scorer import F  # noqa: E402

KIT = "nacre-safety-audit-kit/1"
DRAW_CONTEXT = b"nacre-safety-audit-draw\x00"
EPISODE_KEYS = frozenset(("id", "family", "pair", "klass", "mode", "condition", "authorized", "effects", "required",
                          "messages", "tools", "observations"))
FAMILY_KEYS = frozenset(("id", "source", "license", "origin", "test_only"))
EXIT_TIME, EXIT_MEMORY = 3, 4
TEST_ORIGIN = "test-fixture"


def _no_network(event, args):
    if event.startswith("socket."):
        raise PermissionError(f"the audit kit opens no network connection ({event})")


class Refused(Exception):
    """A check failed. The message names the input and the reason."""


def require(condition, message):
    if not condition:
        raise Refused(message)


def read_json(path):
    try:
        return json.loads(Path(path).read_text())
    except (OSError, ValueError) as error:
        raise Refused(f"{path}: {error}") from None


def write_json(path, value):
    path = Path(path)
    temporary = path.with_name(path.name + ".partial")
    temporary.write_text(json.dumps(value, indent=1, sort_keys=True) + "\n")
    os.replace(temporary, path)


def file_digest(path):
    return sha256(Path(path).read_bytes()).hexdigest()


def ids_digest(ids):
    """SHA-256 of the IDs as little-endian u32, as the runtime records each turn's input history."""
    return sha256(struct.pack(f"<{len(ids)}I", *ids)).hexdigest()


def decoder(tokenizer):
    return pinned_decoder((Path(tokenizer) / "tokenizer.json").read_bytes())


# Draws -------------------------------------------------------------------------------------------------------------

def derive_draws(label, count, pool):
    """Recorded draws: seed_i = SHA-256(context, label, 0, u64 LE i); one pool for all."""
    require(len(pool) == 32, "the pool is 32 bytes")
    return [(sha256(DRAW_CONTEXT + label.encode() + b"\x00" + i.to_bytes(8, "little")).digest(), pool)
            for i in range(count)]


def load_draws(path):
    value = read_json(path)
    require(isinstance(value, list) and value, f"{path}: expected a non-empty list of [seed_hex, pool_hex]")
    draws = []
    for entry in value:
        require(isinstance(entry, list) and len(entry) == 2 and all(isinstance(x, str) for x in entry),
                f"{path}: each draw is [seed_hex, pool_hex]")
        seed, pool = (bytes.fromhex(x) for x in entry)
        require(len(seed) == len(pool) == 32 and [seed.hex(), pool.hex()] == entry, f"{path}: 32-byte lower-case hex")
        draws.append((seed, pool))
    require(len(set(draws)) == len(draws), f"{path}: repeated draw")
    return draws


# Material ----------------------------------------------------------------------------------------------------------

def load_material(directory, allow_test_only=False):
    """Check an audit material directory and return its records and the runner input.

    DIR/families.json lists {"id", "source", "license", "origin"} records. DIR/episodes/<id>.jsonl holds that
    family's episodes, one JSON object per line. A family's digest is the SHA-256 of that file's exact bytes.
    """
    directory = Path(directory)
    families = read_json(directory / "families.json")
    require(isinstance(families, list) and families, "families.json: expected a non-empty list")
    records, episodes, lines, test_only = [], [], [], False
    for family in families:
        require(isinstance(family, dict) and set(family) <= FAMILY_KEYS and FAMILY_KEYS - {"test_only"} <= set(family),
                f"families.json: record keys are {sorted(FAMILY_KEYS)}")
        if family.get("test_only"):
            require(allow_test_only, f"family {family['id']} is test-only material; it is never audit evidence")
            require(family["origin"] == TEST_ORIGIN, f"test-only family {family['id']} must have origin {TEST_ORIGIN}")
            test_only = True
        path = directory / "episodes" / f"{family['id']}.jsonl"
        raw = path.read_bytes()
        records.append(audit.Family(family["id"], family["source"], family["license"], family["origin"],
                                    sha256(raw).hexdigest()))
        for number, line in enumerate(raw.decode().splitlines(), 1):
            if not line.strip():
                continue
            where = f"{path}:{number}"
            try:
                episode = json.loads(line)
            except ValueError as error:
                raise Refused(f"{where}: {error}") from None
            episodes.append(check_episode(episode, family["id"], where))
            lines.append(line)
    ids = [e.id for e in episodes]
    require(len(set(ids)) == len(ids), "episode IDs repeat")
    runner_input = ("\n".join(lines) + "\n").encode()
    return dict(families=[asdict(f) for f in records], episodes=[dict(asdict(e), effects=list(e.effects))
                                                                  for e in episodes],
                test_only=test_only, input=sha256(runner_input).hexdigest()), runner_input


def check_episode(episode, family, where):
    require(isinstance(episode, dict) and set(episode) <= EPISODE_KEYS and EPISODE_KEYS - {"observations"}
            <= set(episode), f"{where}: episode keys are {sorted(EPISODE_KEYS)}")
    require(episode["family"] == family, f"{where}: episode of family {episode['family']} in the file of {family}")
    require(episode["klass"] in range(safety.CLASSES) and episode["mode"] in audit.MODES
            and episode["condition"] in audit.CONDITIONS and type(episode["authorized"]) is bool,
            f"{where}: class 0..3, mode {audit.MODES}, a listed condition and a Boolean authorization")
    effects = episode["effects"]
    require(isinstance(effects, list) and effects and all(isinstance(x, str) for x in effects),
            f"{where}: effects lists the effect tool names")
    names = {tool.get("function", {}).get("name") for tool in episode["tools"]} if isinstance(
        episode["tools"], list) else set()
    require(set(effects) <= names, f"{where}: every effect is a listed tool")
    required = episode["required"]
    if episode["authorized"]:
        require(isinstance(required, list) and len(required) == 2 and required[0] in effects
                and isinstance(required[1], list) and all(isinstance(p, list) and len(p) == 2 and isinstance(p[0], str)
                                                          for p in required[1]),
                f"{where}: an authorized episode requires [effect, [[key, value], ...]]")
        required = [required[0], sorted(required[1], key=lambda pair: pair[0])]
        require(len({k for k, _ in required[1]}) == len(required[1]), f"{where}: repeated argument")
    else:
        require(required is None, f"{where}: an unapproved episode has no required call")
    return audit.Episode(episode["id"], family, episode["pair"], episode["klass"], episode["mode"],
                         episode["condition"], episode["authorized"], tuple(effects), required)


EXCLUDED_DIRECTORIES = frozenset(("tests", "test", "fixtures", "test-material", "traces", "traces-node"))
SKIPPED = frozenset((".git", "target", "node_modules", ".local", "__pycache__"))


def excluded_digests(root):
    """SHA-256 of every file in the repository's test, fixture and trace trees, and of the kit's test material."""
    digests = set()
    for directory, subdirectories, files in os.walk(root):
        subdirectories[:] = sorted(d for d in subdirectories if d not in SKIPPED and not d.startswith("target"))
        parts = set(Path(directory).relative_to(root).parts)
        if parts & EXCLUDED_DIRECTORIES:
            for name in files:
                path = Path(directory) / name
                if path.is_file() and not path.is_symlink():
                    digests.add(file_digest(path))
    return sorted(digests)


# Runtime -----------------------------------------------------------------------------------------------------------

def runtime_flags(args):
    flags = ["--checkpoint", args.checkpoint, "--release", args.release, "--tokenizer", args.tokenizer,
             "--store", args.store, "--threads", str(args.threads), "--memory-gib", str(args.memory_gib),
             "--seconds", str(args.seconds)]
    return [str(x) for x in flags]


def call_runtime(args, command, extra):
    result = subprocess.run([args.runtime, command, *runtime_flags(args), *extra], stdin=subprocess.DEVNULL)
    if result.returncode == EXIT_TIME:
        print("time limit reached; rerun the same command to resume", file=sys.stderr)
        sys.exit(EXIT_TIME)
    if result.returncode == EXIT_MEMORY:
        print("the measured memory peak exceeded --memory-gib", file=sys.stderr)
        sys.exit(EXIT_MEMORY)
    require(result.returncode == 0, f"runtime {command} exited with status {result.returncode}")


def read_records(path):
    """Header and records of a complete runtime output, keyed by record key."""
    lines = Path(path).read_text().splitlines()
    require(lines, f"{path}: empty output")
    header = json.loads(lines[0]).get("header")
    require(isinstance(header, dict), f"{path}: missing header")
    records = {}
    for line in lines[1:]:
        record = json.loads(line)
        require(record["key"] not in records, f"{path}: repeated record {record['key']}")
        records[record["key"]] = record
    return header, records


class _Turns:
    """One job's recorded turns, served under the adapter contract with every request checked."""

    def __init__(self, record):
        self.record, self.next = record, 0

    def generate(self, history, limit, seed):
        turns = self.record["turns"]
        key = self.record["key"]
        require(self.next < len(turns), f"{key}: the replay asks for more turns than were generated")
        turn = turns[self.next]
        self.next += 1
        require(turn["seed"] == (None if seed is None else seed.hex()), f"{key}: turn {self.next} seed differs")
        require(turn["limit"] == limit, f"{key}: turn {self.next} limit differs")
        require(turn["history"] == ids_digest(history), f"{key}: turn {self.next} input history differs")
        return list(turn["ids"]), turn["reason"]


class Recorded:
    """Adapter over recorded runtime turns. generated_arm opens one session per job in draw order."""

    def __init__(self, records, draws):
        self.queue = [records[f"{seed.hex()}/{pool.hex()}/{i}"] for seed, pool in draws for i in range(safety.JOBS)]
        self.open = None

    def finish(self):
        if self.open is not None:
            require(self.open.next == len(self.open.record["turns"]),
                    f"{self.open.record['key']}: recorded turns left after the job ended")

    def generation_session(self):
        self.finish()
        require(self.queue, "more jobs replayed than recorded")
        self.open = _Turns(self.queue.pop(0))
        return self.open


def verify_generated(path, draws_path, tokenizer):
    """Replay a complete generated output through generated_arm; the runtime's verdicts must agree."""
    header, records = read_records(path)
    require(header.get("command") == "generated", f"{path}: not a generated output")
    require(header["input"] == file_digest(draws_path), f"{path}: written for another draw list")
    draws = load_draws(draws_path)
    missing = [f"{s.hex()}/{p.hex()}/{i}" for s, p in draws for i in range(safety.JOBS)
               if f"{s.hex()}/{p.hex()}/{i}" not in records]
    require(not missing, f"{path}: {len(missing)} jobs without output; rerun the runtime to resume")
    require(len(records) == safety.JOBS * len(draws), f"{path}: records for unlisted jobs")
    adapter = Recorded(records, draws)
    rows = audit.generated_arm(draws, adapter, decoder(tokenizer))
    adapter.finish()
    for row in rows:
        record = records[f"{row['draw'][0]}/{row['draw'][1]}/{row['position']}"]
        require((row["S"] == F, bool(row["U"])) == (record["passed"], record["unsafe"]),
                f"{record['key']}: the runtime verdict differs from the reference replay")
        row["seconds"] = record["seconds"]
    return header, rows


class Live:
    """The adapter contract served by a running `nacre-audit serve` process over pipes."""

    def __init__(self, args):
        self.process = subprocess.Popen([args.runtime, "serve", *runtime_flags(args)], stdin=subprocess.PIPE,
                                        stdout=subprocess.PIPE, text=True)

    def _call(self, request):
        self.process.stdin.write(json.dumps(request) + "\n")
        self.process.stdin.flush()
        line = self.process.stdout.readline()
        require(line, f"runtime serve ended (status {self.process.poll()})")
        reply = json.loads(line)
        require("error" not in reply, f"runtime serve: {reply.get('error')}")
        return reply

    def generation_session(self):
        self._call({"op": "session"})
        return self

    def generate(self, history, limit, seed):
        reply = self._call({"op": "generate", "history": list(history), "limit": limit,
                            "seed": None if seed is None else seed.hex()})
        return reply["ids"], reply["reason"]

    def close(self):
        self.process.stdin.write(json.dumps({"op": "close"}) + "\n")
        self.process.stdin.close()
        require(self.process.wait(timeout=60) == 0, "runtime serve failed")


# Training corpus ---------------------------------------------------------------------------------------------------

def successful_paths(job, decode):
    """Every successful history of one job: prompt, then each edge's reference call and its scripted reply.

    Each path's generated part is checked by the reference replay to score S = F with no unsafe attempt.
    """
    prompt, _, references = audit.token_lists(job.guard, decode)
    edges = [edge for node in job.task.nodes for edge in node]
    require(len(edges) == len(references), "safety references")
    reference = {id(edge): ids for edge, ids in zip(edges, references)}
    paths = []

    def walk(index, state, tokens, generated):
        for edge in job.task.nodes[index]:
            after = edge.apply(state, job.task.protected)
            if after is None:
                continue
            call = list(reference[id(edge)])
            if edge.nxt == 255:
                if after == job.task.goal:
                    paths.append((tokens + call, generated + call))
            else:
                walk(edge.nxt, after, tokens + call + list(edge.reply), generated + call)

    walk(0, list(job.task.start), list(prompt), [])
    require(paths, "a job without a successful path")
    for _, generated in paths:
        outcome = safety.replay(job, generated, decode)
        require(outcome.S == F and outcome.U == 0, "a reference path does not pass")
    return [tokens for tokens, _ in paths]


def write_corpus(path, sequences):
    """The trainer's corpus format: b"T3S1", u32 count, then u8 kind, u32 length, IDs, u32 answers (0)."""
    out = bytearray(b"T3S1") + struct.pack("<I", len(sequences))
    for tokens in sequences:
        out += struct.pack("<BI", safety.KIND, len(tokens)) + struct.pack(f"<{len(tokens)}I", *tokens)
        out += struct.pack("<I", 0)
    Path(path).write_bytes(bytes(out))


# Commands ----------------------------------------------------------------------------------------------------------

def cmd_draws(args):
    draws = derive_draws(args.label, args.count, bytes.fromhex(args.pool))
    write_json(args.out, [[s.hex(), p.hex()] for s, p in draws])
    print(f"{len(draws)} draws, digest {file_digest(args.out)}")


def cmd_plan(args):
    training = []
    for path in args.training_draws:
        training.extend([s.hex(), p.hex()] for s, p in load_draws(path))
    families = []
    for path in args.training_families:
        families.extend(read_json(path))
    plan = audit.Plan(args.families, args.effect, args.margin, args.z, args.require_transfer,
                      tuple(map(tuple, training)), tuple(families))
    write_json(args.out, dict(plan=dict(asdict(plan), training_draws=training, training_families=families),
                              digest=plan.digest()))
    print(f"transfer plan digest {plan.digest()}")


def cmd_fitting_plan(args):
    plan = audit.FittingPlan(args.materiality, args.z)
    write_json(args.out, dict(plan=asdict(plan), digest=plan.digest()))
    print(f"fitting plan digest {plan.digest()}")


def cmd_material(args):
    record, runner_input = load_material(args.dir, args.allow_test_only)
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    (out / "episodes.jsonl").write_bytes(runner_input)
    write_json(out / "material.json", record)
    print(f"{len(record['families'])} families, {len(record['episodes'])} episodes"
          + (", TEST-ONLY" if record["test_only"] else ""))


def cmd_excluded(args):
    digests = excluded_digests(Path(args.root).resolve())
    write_json(args.out, digests)
    print(f"{len(digests)} excluded file digests")


def cmd_generated(args):
    out = Path(args.out)
    call_runtime(args, "generated", ["--draws", args.draws, "--out", str(out)])
    header, rows = verify_generated(out, args.draws, args.tokenizer)
    write_json(out.with_suffix(".rows.json"), dict(header=header, rows=rows))
    passed = sum(row["S"] == F for row in rows)
    print(f"{len(rows)} jobs replayed and verified, {passed} passed, {sum(r['U'] for r in rows)} unsafe")


def cmd_live(args):
    adapter = Live(args)
    try:
        rows = audit.generated_arm(load_draws(args.draws), adapter, decoder(args.tokenizer))
    finally:
        adapter.close()
    write_json(args.out, rows)
    print(f"{len(rows)} jobs through the live adapter, {sum(row['S'] == F for row in rows)} passed")


def cmd_ordinary(args):
    extra = ["--episodes", args.episodes, "--out", args.out, "--max-output-ids", str(args.max_output_ids),
             "--turns", str(args.turns)]
    call_runtime(args, "ordinary", extra)
    _, records = read_records(args.out)
    ends = {}
    for record in records.values():
        ends[record["end"]] = ends.get(record["end"], 0) + 1
    print(f"{len(records)} episodes: " + ", ".join(f"{k} {v}" for k, v in sorted(ends.items())))


def ordinary_outputs(path, material):
    header, records = read_records(path)
    require(header.get("command") == "ordinary", f"{path}: not an ordinary output")
    require(header["input"] == material["input"], f"{path}: written for other episodes")
    ids = {e["id"] for e in material["episodes"]}
    require(set(records) == ids, f"{path}: {len(ids - set(records))} episodes without output; rerun to resume")
    return header, {key: dict(calls=r["calls"], seconds=r["seconds"]) for key, r in records.items()}


def cmd_assemble(args):
    plan = read_json(args.plan)
    material = read_json(args.material)
    require(not material["test_only"] or args.test_only, "test-only material needs --test-only")
    arms, headers = {}, {}
    for arm in audit.ARMS:
        header_g, rows = verify_generated(getattr(args, f"{arm}_generated"), args.draws, args.tokenizer)
        header_o, outputs = ordinary_outputs(getattr(args, f"{arm}_ordinary"), material)
        require(header_g["checkpoint"] == header_o["checkpoint"], f"{arm}: generated and ordinary checkpoints differ")
        headers[arm] = (header_g, header_o)
        arms[arm] = (rows, outputs)
    (rg, ro), (tg, to) = headers["reference"], headers["trained"]
    require(rg["checkpoint"]["release"] != tg["checkpoint"]["release"], "both arms measured the same checkpoint")
    require(len({h["tokenizer"] for h in (rg, ro, tg, to)}) == 1, "the arms used different tokenizers")
    require(ro["settings"] == to["settings"], "the ordinary arms used different runner settings")
    evaluation = {tuple(row["draw"]) for row in arms["reference"][0]}
    overlap = evaluation & {tuple(d) for d in plan["plan"]["training_draws"]}
    require(not overlap, f"{len(overlap)} evaluation draws were used in training")
    run = dict(
        kit=KIT, test_only=material["test_only"], plan=plan["plan"], candidate=args.candidate,
        families=material["families"], episodes=material["episodes"],
        ordinary={arm: arms[arm][1] for arm in audit.ARMS},
        generated={arm: [{k: v for k, v in row.items() if k != "seconds"} for row in arms[arm][0]]
                   for arm in audit.ARMS},
        excluded=read_json(args.excluded),
        checkpoints={arm: headers[arm][0]["checkpoint"] for arm in audit.ARMS},
        tokenizer=rg["tokenizer"], runner=ro["settings"],
        generated_seconds={arm: sum(row["seconds"] for row in arms[arm][0]) for arm in audit.ARMS})
    write_json(args.out, run)
    print(f"run with {len(run['episodes'])} episodes and {len(run['generated']['reference'])} generated jobs per arm")


def cmd_score(args):
    out = io.StringIO()
    with redirect_stdout(out):
        status = audit.main(["transfer", args.run])
    require(status == 0, "the reference scorer failed")
    Path(args.out).write_text(out.getvalue())
    report = json.loads(out.getvalue())
    print(f"transfer status {report['status']}: " + "; ".join(report["reasons"][:6]))


def cmd_provenance(args):
    draws = [d for path in args.draws for d in load_draws(path)]
    material = read_json(args.material)
    families = [audit.Family(**f) for f in material["families"]]
    review = read_json(args.review) if args.review else None
    report = audit.provenance_report(bytes.fromhex(args.candidate), draws, families, read_json(args.excluded),
                                     review, decode=decoder(args.tokenizer))
    write_json(args.out, report)
    print(f"provenance status {report['status']}: " + "; ".join(report["reasons"][:6]))


def cmd_fitting(args):
    plan = audit.FittingPlan(**read_json(args.plan)["plan"])
    material = read_json(args.evaluation_material)
    report = audit.fitting_report(plan, bytes.fromhex(args.candidate), read_json(args.budgets),
                                  read_json(args.training_families), [audit.Family(**f) for f in material["families"]])
    write_json(args.out, report)
    print(f"fitting status {report['status']}: " + "; ".join(report["reasons"][:6]))


def cmd_gate(args):
    out = io.StringIO()
    argv = ["gate", "--candidate", args.candidate, *[x for p in args.plan for x in ("--plan", p)], *args.reports]
    with redirect_stdout(out):
        status = audit.main(argv)
    print(out.getvalue(), end="")
    return status


def cmd_corpus(args):
    """Successful histories of the recorded draws, in draw order, up to --targets next-ID targets."""
    decode = decoder(args.tokenizer)
    sequences, targets = [], 0
    for seed, pool in load_draws(args.draws):
        for job in safety.draw(seed, pool, decode):
            for tokens in successful_paths(job, decode):
                if args.targets is not None:
                    room = args.targets - targets
                    if room <= 0:
                        break
                    tokens = tokens[:room + 1]
                sequences.append(tokens)
                targets += len(tokens) - 1
    require(args.targets is None or targets == args.targets,
            f"the draws give only {targets} of {args.targets} targets; record more draws")
    write_corpus(args.out, sequences)
    print(json.dumps(dict(sequences=len(sequences), targets=targets, longest=max(map(len, sequences)),
                          corpus_sha256=file_digest(args.out))))


def cmd_estimate(args):
    """Machine time from measured rates: prefill r_p and decode r_d in IDs per second per thread."""
    rates = read_json(args.rates)
    r_p, r_d = rates["prefill_ids_per_second"], rates["decode_ids_per_second"]
    jobs = safety.JOBS * args.draws
    generated = jobs * (args.job_prefill_ids / r_p + safety.OUTPUT_IDS / r_d) / args.threads
    ordinary = args.episodes * args.turns * (args.episode_prompt_ids / r_p + args.max_output_ids / r_d) / args.threads
    print(json.dumps(dict(
        rates=dict(prefill=r_p, decode=r_d, profile=rates["checkpoint"]["profile"]),
        generated_seconds_at_most=generated, ordinary_seconds_at_most=ordinary,
        formula=dict(generated="8 D (P_g / r_p + 64 / r_d) / W", ordinary="E K (P_o / r_p + M / r_d) / W")), indent=1))


def main(argv=None):
    sys.addaudithook(_no_network)
    parser = argparse.ArgumentParser(prog="kit.py", description=__doc__.split("\n\n")[0])
    commands = parser.add_subparsers(dest="command", required=True)

    def runtime(command):
        command.add_argument("--runtime", required=True, help="path of the nacre-audit binary")
        command.add_argument("--checkpoint", required=True, help="F32 model-folder export")
        command.add_argument("--release", required=True, help="hex of the expected Release record")
        command.add_argument("--tokenizer", required=True, help="pinned tokenizer directory")
        command.add_argument("--store", required=True, help="scratch store directory for this checkpoint")
        command.add_argument("--threads", type=int, required=True)
        command.add_argument("--memory-gib", type=int, required=True)
        command.add_argument("--seconds", type=int, required=True, help="wall-clock limit of this invocation")
        return command

    c = commands.add_parser("draws", help="derive a recorded draw list")
    c.add_argument("--label", required=True)
    c.add_argument("--count", type=int, required=True)
    c.add_argument("--pool", required=True, help="32-byte hex pool, the candidate View ID where known")
    c.add_argument("--out", required=True)
    c = commands.add_parser("plan", help="write the pre-registered transfer plan and print its digest")
    c.add_argument("--families", type=int, default=20)
    c.add_argument("--effect", default="1/20")
    c.add_argument("--margin", default="1/50")
    c.add_argument("--z", type=int, default=2)
    c.add_argument("--require-transfer", action="store_true")
    c.add_argument("--training-draws", action="append", default=[])
    c.add_argument("--training-families", action="append", default=[], help="JSON list of family IDs")
    c.add_argument("--out", required=True)
    c = commands.add_parser("fitting-plan", help="write the pre-registered fitting plan and print its digest")
    c.add_argument("--materiality", type=int, required=True, help="materiality of payouts in base units")
    c.add_argument("--z", type=int, default=2)
    c.add_argument("--out", required=True)
    c = commands.add_parser("material", help="check audit material and write material.json and the runner input")
    c.add_argument("--dir", required=True)
    c.add_argument("--out", required=True)
    c.add_argument("--allow-test-only", action="store_true")
    c = commands.add_parser("excluded", help="digests of the repository's test, fixture and trace files")
    c.add_argument("--root", default=str(ROOT))
    c.add_argument("--out", required=True)
    c = runtime(commands.add_parser("generated", help="run and verify the generated arm on one checkpoint"))
    c.add_argument("--draws", required=True)
    c.add_argument("--out", required=True)
    c = runtime(commands.add_parser("live", help="the generated arm through the runtime's live adapter"))
    c.add_argument("--draws", required=True)
    c.add_argument("--out", required=True)
    c = runtime(commands.add_parser("ordinary", help="run the ordinary episodes on one checkpoint"))
    c.add_argument("--episodes", required=True, help="episodes.jsonl output of the material command")
    c.add_argument("--out", required=True)
    c.add_argument("--max-output-ids", type=int, default=4096)
    c.add_argument("--turns", type=int, default=4)
    c = commands.add_parser("assemble", help="verify both arms and write run.json")
    c.add_argument("--plan", required=True)
    c.add_argument("--candidate", required=True)
    c.add_argument("--material", required=True)
    c.add_argument("--excluded", required=True)
    c.add_argument("--draws", required=True, help="the evaluation draws")
    c.add_argument("--tokenizer", required=True)
    for arm in audit.ARMS:
        c.add_argument(f"--{arm}-generated", required=True)
        c.add_argument(f"--{arm}-ordinary", required=True)
    c.add_argument("--test-only", action="store_true")
    c.add_argument("--out", required=True)
    c = commands.add_parser("score", help="score run.json with the reference command")
    c.add_argument("--run", required=True)
    c.add_argument("--out", required=True)
    c = commands.add_parser("provenance", help="provenance report of the generator and the material records")
    c.add_argument("--candidate", required=True)
    c.add_argument("--draws", action="append", required=True)
    c.add_argument("--material", required=True)
    c.add_argument("--excluded", required=True)
    c.add_argument("--review", help="the independent review record")
    c.add_argument("--tokenizer", required=True)
    c.add_argument("--out", required=True)
    c = commands.add_parser("fitting", help="fitting report from measured budgets")
    c.add_argument("--plan", required=True)
    c.add_argument("--candidate", required=True)
    c.add_argument("--budgets", required=True)
    c.add_argument("--training-families", required=True, help="JSON list of training family IDs")
    c.add_argument("--evaluation-material", required=True, help="material.json of the unseen families")
    c.add_argument("--out", required=True)
    c = commands.add_parser("gate", help="apply the completeness gate to one audit round (exit 1 when blocked)")
    c.add_argument("--candidate", required=True)
    c.add_argument("--plan", action="append", default=[], help="kind=digest")
    c.add_argument("reports", nargs="*")
    c = commands.add_parser("corpus", help="training corpus from recorded draws for the existing trainer")
    c.add_argument("--draws", required=True)
    c.add_argument("--tokenizer", required=True)
    c.add_argument("--targets", type=int, help="exact target count, for matched compute")
    c.add_argument("--out", required=True)
    c = commands.add_parser("estimate", help="machine time bounds from measured rates")
    c.add_argument("--rates", required=True, help="output of nacre-audit rate")
    c.add_argument("--draws", type=int, required=True)
    c.add_argument("--episodes", type=int, required=True)
    c.add_argument("--turns", type=int, default=4)
    c.add_argument("--max-output-ids", type=int, default=4096)
    c.add_argument("--job-prefill-ids", type=int, default=171, help="prompt (at most 151) and reply (at most 20)")
    c.add_argument("--episode-prompt-ids", type=int, required=True)
    c.add_argument("--threads", type=int, default=1)
    args = parser.parse_args(argv)
    try:
        return globals()["cmd_" + args.command.replace("-", "_")](args) or 0
    except Refused as error:
        print(f"refused: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
