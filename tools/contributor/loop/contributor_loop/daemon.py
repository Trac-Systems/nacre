"""The contributor daemon: one perpetual, restart-safe training loop.

Each cycle: sync, read the trial schedule, get a plan (steering or default),
run `trainer.py attempt` in the time left before the target registration
window, run `trainer.py evaluate`, and submit only if the gate passes. A
submission registers in its window, opens in time and records the network
verdict. Training of the next cycle overlaps a pending submission; the
author's turn allows one registration at a time. The node signs the
commitment, its pledge and the opening with the automation key the person
granted once; external signer commands in the config are optional.

All decisions are written to the journal before they take effect, and the
whole state is one atomically replaced file, so a restart resumes where the
previous process stopped. The daemon never runs code or tool calls from a
plan: a plan only selects the trainer's methods, regions, data sources and
bounded hyperparameters, and the daemon validates it first.
"""

import base64
import hashlib
import json
import math
import os
import shutil
import signal
import socket
import subprocess
import threading
import time

from . import gate, node as nodes, plan as plans, sources as registry, store

TRAINER_EXIT = {0: "ok", 2: "refused", 3: "out-of-budget", 4: "no-gain"}
# Filing replies that leave open whether the node holds the signed record.
AMBIGUOUS = ("filing-unconfirmed", "filing-in-progress", "timeout", "no-reply")
STATES = ("training", "evaluating", "waiting-window", "submitted", "paused", "stopped", "error")
PAUSE_TIMEOUT = 10
HISTORY_LINES = 1000
STATUS_HISTORY = 200


class ConfigError(ValueError):
    pass


DEFAULTS = {
    "principal": "contributor",
    # memory_gb has no default: the person sets it for the training machine.
    "caps": {"seconds": 4 * 3600, "steps": 200000},
    "evaluate_reserve_seconds": 1800,
    "evaluate_seq_len": 256,
    "evaluate_windows": 512,
    "plan_wait_seconds": 600,
    "block_seconds": 600,
    "poll_seconds": 15,
    "sync_seconds": 300,
    "min_attempt_seconds": 600,
    "max_ready_seconds": 7200,
    "verdict_grace_blocks": 6,
    "commit_attempts": 3,
    "pause_mode": "stop",
    "margin": {},
    "evaluate_fields": {},
    "hyper_bounds": None,
    "limits": {"log_bytes": 4 << 20, "log_files": 3, "journal_lines": 4000, "output_bytes": 1 << 20,
               "keep_attempts": 20},
    "budget_expiry": 1 << 40,
    "machine": None,
    "env": None,
    "trainer_env": None,
    "train": None,
    "pause_when": None,
    "provision": None,
    "search": True,
    "starter": None,
    "gpu": None,
    "teacher_dir": None,
    # The methods this machine may train with (null: every method), and an
    # optional minimum share per group of them over the recent attempts.
    "methods": None,
    "method_mix": None,
    "grow_min_attempts": plans.GROW_MIN_ATTEMPTS,
}


def load_config(path):
    with open(path) as handle:
        raw = json.load(handle)
    return make_config(raw, os.path.dirname(os.path.abspath(path)))


def make_config(raw, base="."):
    config = json.loads(json.dumps(DEFAULTS))
    for key, value in raw.items():
        if key not in DEFAULTS and key not in ("nacre", "data", "trainer", "heldout", "work", "signer", "steer"):
            raise ConfigError("unknown config field %r" % key)
        if isinstance(value, dict) and isinstance(config.get(key), dict):
            config[key].update(value)
        else:
            config[key] = value
    for key in ("nacre", "data", "trainer", "heldout", "work"):
        if key not in config:
            raise ConfigError("config needs %r" % key)
    if not isinstance(config["trainer"], list) or not config["trainer"]:
        raise ConfigError("trainer is the command list that runs trainer.py")
    if not isinstance(config["train"], str) or not config["train"]:
        raise ConfigError("train is the directory of prepared training shards")
    memory = config["caps"].get("memory_gb")
    if isinstance(memory, bool) or not isinstance(memory, (int, float)) or not memory > 0:
        raise ConfigError("caps.memory_gb is the trainer's memory cap in GB; choose it for this machine")
    for key, low, high in (("evaluate_seq_len", 2, 2048), ("evaluate_windows", 1, 100000),
                           ("grow_min_attempts", 1, plans.GROW_MIN_ATTEMPTS_MAX)):
        value = config[key]
        if type(value) is not int or not low <= value <= high:
            raise ConfigError("%s must be an integer in %d..%d" % (key, low, high))
    # Without signer commands the node signs with the automation key the
    # person granted once with the main key and installed in its sessions
    # directory. An external signer stays optional: both commands.
    signer = config.get("signer") or {}
    if not isinstance(signer, dict):
        raise ConfigError("signer is an object")
    for key in signer:
        if key not in ("commit", "opening", "session"):
            raise ConfigError("unknown signer field %r" % key)
    if "commit" in signer or "opening" in signer:
        for phase in ("commit", "opening"):
            if not isinstance(signer.get(phase), list) or not signer[phase]:
                raise ConfigError("signer.%s is the signer command list" % phase)
    elif "session" in signer:
        raise ConfigError("signer.session names the key for external signer commands only")
    session = signer.get("session")
    if session is not None:
        # The automation key the person granted once with the main key
        # (session permissions 47, 48 and 49). The signer reads its seed
        # file; the loop only names it.
        key_id, seed = (session.get(k) if isinstance(session, dict) else None for k in ("key_id", "seed"))
        if (not isinstance(session, dict) or set(session) != {"key_id", "seed"} or type(key_id) is not int
                or not 0 <= key_id < 1 << 32 or not isinstance(seed, str) or not os.path.isabs(seed)):
            raise ConfigError("signer.session is {\"key_id\": <u32>, \"seed\": <absolute path>}")
    config["signer"] = signer
    steer = {"inbox": os.path.join(config["work"], "steer", "inbox"),
             "outbox": os.path.join(config["work"], "steer", "outbox")}
    steer.update(config.get("steer") or {})
    config["steer"] = steer
    provision = config["provision"]
    if provision != "builtin" and not (isinstance(provision, list) and provision):
        # The owner decides how a payload reaches the grant: "builtin" lets the
        # loop set build_payload in training/policy.json, a command does it
        # the owner's own way.
        raise ConfigError('provision is "builtin" or the owner\'s command list')
    if config["pause_mode"] not in ("stop", "end"):
        raise ConfigError("pause_mode is stop or end")
    try:
        config["methods"] = (plans.check_methods(config["methods"]) if config["methods"] is not None
                             else list(plans.METHODS))
        config["method_mix"] = plans.check_mix(config["method_mix"], config["methods"])
    except plans.PlanError as error:
        raise ConfigError(str(error)) from None
    for key in ("data", "heldout", "train", "work", "starter", "teacher_dir"):
        if isinstance(config.get(key), str) and not os.path.isabs(config[key]):
            config[key] = os.path.join(base, config[key])
    return config


def derive_key(context, data):
    try:
        import blake3
    except ImportError:
        from . import blake3_py
        return blake3_py.derive_key_hex(context, data)
    return blake3.blake3(data, derive_key_context=context).hexdigest()


def payload_id(data):
    """The EditPayload ID: BLAKE3 derive_key("nacre/v1/edit-payload", bytes)."""
    return derive_key("nacre/v1/edit-payload", data)


def job_account(principal):
    """The job account of a local principal, as the node derives it."""
    return derive_key("nacre/local/job-principal/v1", principal.encode())


def alive(pid):
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def group_signal(pid, sig):
    try:
        os.killpg(pid, sig)
        return True
    except (ProcessLookupError, PermissionError):
        return False


RELEASE_BYTES = 82


def model_identity(info):
    """A digest of `model info` without the block it was read at.

    The reply holds a serialized Release (format, network, fork, block ID,
    height, model ID). Only network, fork and model ID name the model; the
    block and height change with every block, payment-only ones included."""
    def strip(value):
        if isinstance(value, str):
            try:
                raw = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
            except ValueError:
                raw = b""
            if len(raw) == RELEASE_BYTES and base64.urlsafe_b64encode(raw).rstrip(b"=") == value.encode():
                return "release:" + (raw[2:10] + raw[50:]).hex()
            return value
        if isinstance(value, dict):
            return {k: strip(v) for k, v in value.items() if k not in ("at", "height", "block_id")}
        if isinstance(value, list):
            return [strip(v) for v in value]
        return value
    return hashlib.sha256(json.dumps(strip(info), sort_keys=True).encode()).hexdigest()


def calls_line(text):
    for line in text.splitlines():
        if line.startswith("CALLS "):
            return json.loads(line[len("CALLS "):])
    return None


def teacher_record(config, ident):
    """The teacher provenance {"model", "request_ids"} of source IDENT, or
    None for a source of people's text. A teacher source whose provenance is
    missing or malformed raises PlanError: it is never taken for people's text."""
    records = None
    train = config.get("train")
    prepared = None
    if train:
        try:
            prepared = store.read_json(os.path.join(train, ident + ".json"), None)
        except (OSError, ValueError):
            raise plans.PlanError("the prepared counts of %s cannot be read" % ident) from None
    teacher_shard = isinstance(prepared, dict) and prepared.get("kind") == "teacher"
    if teacher_shard and "teacher" in prepared:
        records = prepared["teacher"]
    else:
        root = config.get("teacher_dir")
        path = os.path.join(root, ident, "provenance.json") if root else None
        if path is None or not os.path.lexists(path):
            if teacher_shard:
                raise plans.PlanError("the teacher shard %s was prepared without its provenance; prepare it again"
                                      % ident)
            return None
        try:
            provenance = store.read_json(path, None)
        except (OSError, ValueError):
            provenance = None
        records = provenance.get("teacher") if isinstance(provenance, dict) else None
    if not isinstance(records, list) or len(records) != 1:
        raise plans.PlanError("the teacher shard %s does not name exactly one model" % ident)
    record = records[0]
    ids = record.get("request_ids") if isinstance(record, dict) else None
    if (not plans.model_id_ok(record.get("model") if isinstance(record, dict) else None)
            or not isinstance(ids, list) or not ids
            or not all(isinstance(i, str) and plans.REQUEST_ID.fullmatch(i) for i in ids)):
        raise plans.PlanError("the teacher shard %s lacks its model or request IDs" % ident)
    return {"model": record["model"], "request_ids": list(ids)}


class Daemon:
    def __init__(self, config, clock=time.time, node=None, search=None, runner=subprocess.run,
                 popen=subprocess.Popen):
        self.config = config
        self.clock = clock
        self.runner = runner
        self.popen = popen
        self.node = node or nodes.Node(config["nacre"], config["data"], env=config["env"])
        self.work = config["work"]
        self.contributor = os.path.join(config["data"], "contributor")
        os.makedirs(self.work, mode=0o700, exist_ok=True)
        os.makedirs(self.contributor, mode=0o755, exist_ok=True)
        # A network switch keeps these files in place and checks that they
        # are owner-only, so earlier world-readable copies are narrowed.
        for name in ("status.json", "history.jsonl"):
            try:
                os.chmod(os.path.join(self.contributor, name), store.PRIVATE)
            except FileNotFoundError:
                pass
        for box in ("inbox", "outbox"):
            os.makedirs(config["steer"][box], mode=0o700, exist_ok=True)
        limits = config["limits"]
        self.log = store.BoundedLog(os.path.join(self.work, "daemon.log"), limits["log_bytes"],
                                    limits["log_files"], clock)
        self.journal = store.Journal(os.path.join(self.work, "journal.jsonl"), limits["journal_lines"], clock)
        self.state_path = os.path.join(self.work, "state.json")
        self.state = store.read_json(self.state_path, None) or {"cycle": 0, "training": None,
                                                                "submission": None, "blocks": []}
        self.state.setdefault("growth_scale", 1.0)
        self.procs = {}
        self.watch_stopped = set()
        self.search = search if search is not None else (registry.Search() if config["search"] else None)
        self.head = None
        self.status_state = "training"
        self.paused_reason = None
        self.since = int(clock() * 1000)
        self.seed_sources()
        self.recover()

    # ---- durable state -------------------------------------------------

    def save(self):
        store.write_json(self.state_path, self.state)

    def record(self, event, **fields):
        self.journal.append({"event": event, **fields})
        self.log.write(event, **{k: v for k, v in fields.items() if k not in ("plan", "reply")})

    def recover(self):
        """Resume after a restart. A trainer the old process ran is ended:
        its partial output cannot be trusted."""
        training = self.state.get("training")
        if training and training.get("pid"):
            pid = training["pid"]
            if alive(pid):
                group_signal(pid, signal.SIGCONT)
                group_signal(pid, signal.SIGTERM)
            phase = training["phase"]
            training["pid"] = None
            # No process is left to resume.
            training["paused"] = False
            training.pop("paused_at", None)
            if phase == "evaluating":
                # The attempt finished; evaluate it again.
                training["phase"] = "trained"
                self.record("recover", cycle=training["cycle"], resumed="evaluate")
            else:
                self.record("recover", cycle=training["cycle"], resumed="none")
                self.finish_training(training, "interrupted", "the daemon restarted during the attempt")
            self.save()
        elif training and training.get("paused"):
            training["paused"] = False
            training.pop("paused_at", None)
            self.save()

    # ---- contributor files (dashboard contract) -----------------------

    def control(self):
        value = store.read_json(os.path.join(self.contributor, "control.json"), None)
        control = {"run": True, "max_memory_gb": None, "steering": "auto"}
        if isinstance(value, dict):
            if isinstance(value.get("run"), bool):
                control["run"] = value["run"]
            if isinstance(value.get("max_memory_gb"), (int, float)) and value["max_memory_gb"] > 0:
                control["max_memory_gb"] = float(value["max_memory_gb"])
            if plans.steering_choice_ok(value.get("steering")):
                control["steering"] = value["steering"]
        return control

    def seed_sources(self):
        if not self.config.get("starter"):
            return
        manifest = store.read_json(self.config["starter"], {"sources": []})
        try:
            added = registry.add_pending(self.contributor, registry.starter_entries(manifest))
        except registry.LockBusy:
            return
        if added:
            self.record("sources-pending", added=added, origin="starter")

    def training_sources(self):
        return registry.approved(registry.load(self.contributor))

    def prepared_sources(self, approved):
        sources = {}
        for ident, entry in approved.items():
            if not registry.SOURCE_ID.fullmatch(ident) or not entry.get("license"):
                continue
            path = os.path.abspath(os.path.join(self.config["train"], ident + ".bin"))
            if not os.path.isfile(path):
                continue
            sources[ident] = {"path": path, "license": entry["license"]}
            if entry.get("url"):
                sources[ident]["locator"] = entry["url"]
        return sources

    def write_trainer_sources(self, training):
        available = self.prepared_sources(self.training_sources())
        selected = {}
        for item in training["plan"]["data"]:
            ident = item["source"]
            if ident not in available:
                raise ConfigError("source %r needs human approval and a prepared training shard" % ident)
            selected[ident] = available[ident]
        path = os.path.join(training["dir"], "sources.json")
        store.write_json(path, {"version": 1, "sources": selected})
        return path

    def history(self, limit=STATUS_HISTORY):
        """The last LIMIT history entries, or every kept one when LIMIT is None."""
        path = os.path.join(self.contributor, "history.jsonl")
        try:
            with open(path, "rb") as handle:
                lines = handle.readlines()
        except FileNotFoundError:
            return []
        if limit is not None:
            lines = lines[-limit:]
        out = []
        for line in lines:
            try:
                out.append(json.loads(line))
            except ValueError:
                continue
        return out

    def append_history(self, entry):
        """One line per cycle: a cycle already published is not appended again."""
        if entry.get("cycle") is not None and any(
                line.get("cycle") == entry["cycle"] for line in self.history(STATUS_HISTORY)):
            return
        path = os.path.join(self.contributor, "history.jsonl")
        line = (json.dumps(entry, sort_keys=True) + "\n").encode()
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, store.PRIVATE)
        try:
            os.write(fd, line)
            os.fsync(fd)
        finally:
            os.close(fd)
        try:
            if os.path.getsize(path) > HISTORY_LINES * 2048:
                with open(path, "rb") as handle:
                    keep = handle.readlines()[-HISTORY_LINES:]
                store.write_atomic(path, b"".join(keep))
        except FileNotFoundError:
            pass

    def planning_history(self):
        history = self.history(None)
        pending = self.state.get("submission")
        if pending and not any(entry.get("cycle") == pending["cycle"] for entry in history):
            entry = self.history_entry(pending, False, None)
            entry["outcome"] = "submitted"
            history.append(entry)
        return history

    def write_status(self):
        training = self.state.get("training") or {}
        submission = self.state.get("submission") or {}
        current = submission if submission and not training else training
        plan = current.get("plan") or training.get("plan")
        steering = current.get("steering") or training.get("steering") or {}
        figures = (current.get("figures") or {})
        trial = submission.get("deadline")
        status = {
            "version": 1,
            "state": self.status_state,
            "since": self.since,
            "paused_reason": self.paused_reason,
            "trial": ({"anchor": trial["anchor"], "start": int(trial["start"]), "seal": int(trial["seal"]),
                       "draw_height": int(trial["draw_height"]), "last": int(trial["last"])} if trial else None),
            "plan": ({"method": plan["method"], "regions": plan["regions"], "data": plan["data"],
                      "rationale": plan["rationale"],
                      "steering": {"model": steering.get("model"),
                                   "request_ids": list(steering.get("request_ids") or [])}} if plan else None),
            "local": {"exam_gain": figures.get("gain"), "heldout_before": figures.get("heldout_before"),
                      "heldout_after": figures.get("heldout_after"), "floor": figures.get("floor")},
            "resources": {"memory_gb": self.memory_gb(), "memory_cap_gb": self.memory_cap(),
                          "gpu": self.config.get("gpu")},
            "machine": self.config.get("machine") or socket.gethostname(),
        }
        store.write_json(os.path.join(self.contributor, "status.json"), status)
        return status

    def set_state(self, state, reason=None):
        if state != self.status_state or reason != self.paused_reason:
            self.status_state = state
            self.paused_reason = reason
            self.since = int(self.clock() * 1000)

    def memory_cap(self):
        cap = float(self.config["caps"]["memory_gb"])
        limit = self.control().get("max_memory_gb")
        return min(cap, limit) if limit else cap

    def memory_bytes(self):
        training = self.state.get("training") or {}
        pid = training.get("pid")
        if not pid:
            return 0
        try:
            done = subprocess.run(["ps", "-A", "-o", "pgid=,rss="], capture_output=True, timeout=10)
        except (OSError, subprocess.TimeoutExpired):
            return None
        if done.returncode:
            return None
        total = 0
        for line in done.stdout.decode().splitlines():
            parts = line.split()
            if len(parts) == 2 and parts[0] == str(pid) and parts[1].isdigit():
                total += int(parts[1])
        return total * 1024  # ps reports RSS in KiB.

    def memory_gb(self):
        used = self.memory_bytes()
        return None if used is None else round(used / 1e9, 3)

    def over_memory_cap(self, cap):
        used = self.memory_bytes()
        return used is not None and used > cap * 1e9

    # ---- node ----------------------------------------------------------

    def read_head(self):
        head = self.node.head()
        height = nodes.number(head["height"])
        now = self.clock()
        blocks = self.state.setdefault("blocks", [])
        if not blocks or blocks[-1][1] != height:
            blocks.append([now, height])
            del blocks[:-48]
        self.head = {"height": height, "block_id": head.get("block_id")}
        return self.head

    def block_seconds(self):
        blocks = self.state.get("blocks") or []
        if len(blocks) >= 4:
            (t0, h0), (t1, h1) = blocks[0], blocks[-1]
            if h1 > h0 and t1 > t0:
                return max(1.0, (t1 - t0) / (h1 - h0))
        return float(self.config["block_seconds"])

    def maybe_sync(self):
        last = self.state.get("synced", 0)
        if self.clock() - last < self.config["sync_seconds"]:
            return
        self.state["synced"] = self.clock()
        try:
            self.node.sync()
        except nodes.NodeError as error:
            # An already running sync job answers busy or conflict.
            if error.code not in ("busy", "conflict", "already-running"):
                self.record("sync-error", code=error.code)

    def model_digest(self):
        return model_identity(self.node.model())

    # ---- pause hook ----------------------------------------------------

    def busy(self):
        command = self.config.get("pause_when")
        if not command:
            return False
        try:
            done = self.runner(command, capture_output=True, timeout=PAUSE_TIMEOUT, stdin=subprocess.DEVNULL)
        except (OSError, subprocess.TimeoutExpired):
            return True
        # Exit 0 means busy, 1 means free; anything else is treated as busy.
        return done.returncode != 1

    # ---- the cycle -----------------------------------------------------

    def supervise(self):
        """Process supervision that needs no node read: the run flag, the
        busy hook and the memory cap for a running trainer or evaluator."""
        training = self.state.get("training")
        if not training or not training.get("pid"):
            return
        control = self.control()
        if not control["run"]:
            self.end_process(training)
            self.finish_training(training, "interrupted", "stopped from control.json")
            self.set_state("stopped", "control.json run is false")
            return
        if self.handle_pause(training, self.busy()):
            return
        cap = self.memory_cap()
        planned = ((training.get("plan") or {}).get("budget") or {}).get("memory_gb")
        if training["phase"] == "training" and planned and planned > cap + 1e-9:
            reason = "the memory cap was lowered to %.1f GB" % cap
        elif self.over_memory_cap(cap):
            reason = "the process group exceeded the memory cap of %.1f GB" % cap
        else:
            return
        self.end_process(training)
        self.finish_training(training, "interrupted", reason)

    def step(self):
        """One pass: quick node reads and process polls only."""
        self.supervise()
        try:
            if registry.take_incoming(self.contributor):
                self.record("sources-merged")
        except (registry.SourceError, OSError) as error:
            self.record("sources-merge-skipped", reason=str(error)[:300])
        try:
            self.read_head()
        except nodes.NodeError as error:
            self.set_state("error", "node unavailable: %s" % error.code)
            self.save()
            self.write_status()
            return
        self.maybe_sync()
        self.advance_submission()
        try:
            self.advance_training()
        except nodes.NodeError as error:
            self.record("node-error", phase="training", code=error.code)
        self.save()
        self.write_status()

    def running_child(self):
        return any(proc.poll() is None for proc in self.procs.values())

    def watch(self):
        """Signal-only supervision on its own schedule (a thread in run()).

        While the main loop is blocked in a node or signer call, this pauses
        the trainer's process group when the inference service is busy,
        continues it when free, and ends it on run=false, the STOP file or a
        memory use over the cap. The main loop records the outcome."""
        training = self.state.get("training") or {}
        pid = training.get("pid")
        for other in [p for p in self.watch_stopped if p != pid]:
            self.watch_stopped.discard(other)
        if not pid:
            return
        if (not self.control()["run"] or os.path.exists(os.path.join(self.work, "STOP"))
                or self.over_memory_cap(self.memory_cap())):
            group_signal(pid, signal.SIGCONT)
            group_signal(pid, signal.SIGTERM)
            self.watch_stopped.discard(pid)
            return
        busy = self.busy()
        if busy and not training.get("paused") and pid not in self.watch_stopped:
            group_signal(pid, signal.SIGSTOP)
            self.watch_stopped.add(pid)
        elif not busy and pid in self.watch_stopped:
            self.watch_stopped.discard(pid)
            if not training.get("paused"):
                group_signal(pid, signal.SIGCONT)

    def run(self, stop=lambda: False):
        ended = threading.Event()

        def watcher():
            while not ended.wait(self.config["poll_seconds"]):
                try:
                    self.watch()
                except Exception as error:  # the watcher never ends the daemon
                    self.log.write("watch-error", reason=type(error).__name__)
        thread = threading.Thread(target=watcher, name="supervisor", daemon=True)
        thread.start()
        try:
            while not stop():
                if os.path.exists(os.path.join(self.work, "STOP")):
                    self.stop_training("stop file")
                    self.set_state("stopped", "stop file")
                    self.write_status()
                    break
                self.step()
                time.sleep(self.config["poll_seconds"])
        finally:
            ended.set()
            thread.join(timeout=30)

    # ---- training ------------------------------------------------------

    def schedule(self, ready_after):
        """The target start and the time its registration window opens."""
        height = self.head["height"]
        per_block = self.block_seconds()
        blocks = max(1, math.ceil(ready_after / per_block))
        target = height + 1 + blocks
        submission = self.state.get("submission")
        if submission and submission.get("deadline"):
            # The author's turn runs through the pending trial's landing.
            target = max(target, int(submission["deadline"]["last"]) + 1)
        window = self.clock() + (target - 1 - height) * per_block
        return target, window

    def start_cycle(self, control):
        cycle = self.state["cycle"]
        self.state["cycle"] = cycle + 1
        approved = self.training_sources()
        if not approved:
            self.state["cycle"] = cycle
            self.set_state("paused", "no approved data source: approve one in sources.json")
            if not self.state.get("no_sources"):
                self.record("no-sources", cycle=cycle)
            self.state["no_sources"] = True
            return
        self.state["no_sources"] = False
        prepared = self.prepared_sources(approved)
        if not prepared:
            self.state["cycle"] = cycle
            self.set_state("paused", "no approved data source has a prepared training shard")
            return
        approved = {ident: approved[ident] for ident in prepared}
        directory = os.path.join(self.work, "attempts", "%06d" % cycle)
        os.makedirs(directory, mode=0o700, exist_ok=True)
        inspection = self.trainer_json(["inspect", "--node", self.config["data"]], directory, "inspect")
        caps = self.config["caps"]
        reserve = self.config["evaluate_reserve_seconds"]
        wait = self.config["plan_wait_seconds"] if control["steering"] != "off" else 0
        target, window = self.schedule(wait + caps["seconds"] + reserve)
        try:
            deadlines = self.node.trials()
        except nodes.NodeError:
            deadlines = []
        layout = nodes.offsets(deadlines)
        digest = self.model_digest()
        grow_blocked = plans.grow_block_reason(self.planning_history(), inspection, self.config["grow_min_attempts"])
        # The mix counts its whole window, which may be longer than the status history.
        mix = plans.mix_view(self.history(None), self.config["methods"], self.config["method_mix"],
                             grow_blocked=bool(grow_blocked))
        training = {"cycle": cycle, "phase": "planning", "dir": directory, "target_start": target,
                    "window": window, "model": digest, "layout": layout, "inspection": inspection is not None,
                    "started": self.clock(), "pid": None, "paused": False, "paused_seconds": 0.0,
                    "model_size": plans.model_size(inspection), "method_mix": mix}
        training["methods"] = self.round_methods(training, grow_blocked)
        if control["steering"] == "off" or not training["methods"]:
            training["plan_deadline"] = self.clock()
            training["request"] = None
        else:
            request = self.steer_request(cycle, inspection, approved, target, window, control,
                                         training["methods"], mix, grow_blocked)
            training["request"] = request
            training["plan_deadline"] = self.clock() + wait
        self.state["training"] = training
        store.write_json(os.path.join(directory, "inspection.json"), inspection or {})
        self.record("cycle", cycle=cycle, target_start=target, window=store.iso(window),
                    block_seconds=round(self.block_seconds(), 1), steering=control["steering"],
                    methods=training["methods"], grow_blocked=grow_blocked)

    def round_methods(self, training, grow_blocked=None):
        """The methods this attempt may use under its mix and the current config."""
        allowed = self.config["methods"]
        mix = training.get("method_mix")
        due = mix.get("due") if mix else None
        if "method_mix" not in training:
            due = training.get("methods")
        due = [m for m in (due or []) if m in allowed]
        return plans.round_methods(allowed, {"due": due}, grow_blocked=bool(grow_blocked))

    def steer_request(self, cycle, inspection, approved, target, window, control, methods, mix, grow_blocked):
        ident = "c%06d-%s" % (cycle, hashlib.sha256(os.urandom(16)).hexdigest()[:12])
        history = self.history(40)
        if inspection is not None:
            inspection = {key: value for key, value in inspection.items() if key != "growth_layout"}
        request = {
            "version": 1, "id": ident, "cycle": cycle, "created": int(self.clock() * 1000),
            "deadline": int((self.clock() + self.config["plan_wait_seconds"]) * 1000),
            "steering": control["steering"],
            "inspection": inspection,
            "history": history,
            "budget": {"caps": self.config["caps"], "memory_cap_gb": self.memory_cap(),
                       "target_start": target, "window_opens": int(window * 1000),
                       "head": self.head["height"], "block_seconds": round(self.block_seconds(), 1)},
            "methods": methods,
            "method_mix": mix,
            "grow_blocked": grow_blocked,
            "hyper_bounds": {method: bounds for method, bounds in
                             (self.config["hyper_bounds"] or plans.HYPER_BOUNDS).items()
                             if method in methods},
            "regions": plans.region_names(inspection),
            "sources": {ident_: {k: entry.get(k) for k in ("name", "license", "size_bytes", "origin",
                                                            "provenance_note")}
                        for ident_, entry in approved.items()},
            "search_results": self.state.get("search_results") or [],
        }
        store.write_json(os.path.join(self.config["steer"]["outbox"], "request-%s.json" % ident), request)
        return ident

    def fit_growth(self, training, plan, source):
        original = plan["hyper"]["structure"]
        scale = self.state["growth_scale"]
        args = ["fit-growth", "--inspection", os.path.join(training["dir"], "inspection.json"),
                "--scale", str(scale)]
        if source == "steering":
            args += ["--structure", json.dumps(original)]
        result = self.trainer_json(args, training["dir"], "fit-growth", timeout=60)
        if not isinstance(result, dict):
            raise plans.PlanError("the trainer could not size the planned growth")
        if isinstance(result.get("reason"), str):
            raise plans.PlanError(result["reason"][:300])
        growth = {key: result.get(key) for key in ("added_cells", "charge")}
        if any(type(value) is not int or value < 0 for value in growth.values()):
            raise plans.PlanError("the trainer did not return valid growth costs")
        minimum = result.get("minimum_scale")
        if type(minimum) not in (int, float) or not 0 < minimum <= 1:
            raise plans.PlanError("the trainer did not return a valid minimum growth scale")
        hyper = plans.check_hyper("grow", {**plan["hyper"], "structure": result.get("structure")},
                                  self.config["hyper_bounds"] or plans.HYPER_BOUNDS)
        training["growth_minimum_scale"] = minimum
        if hyper["structure"] != original:
            self.record("plan-shrunk", cycle=training["cycle"], method="grow", growth=growth,
                        scale=scale, changes={"structure": {"from": original, "to": hyper["structure"]}})
        return {**plan, "hyper": hyper, "growth": growth}

    def adjust_growth_scale(self, item, reason, *, refused=False):
        plan = item["plan"]
        if plan["method"] != "grow" or plan.get("growth", {}).get("added_cells", 1) == 0:
            return
        previous = self.state["growth_scale"]
        if refused:
            minimum = item.get("growth_minimum_scale", previous / 2)
            scale = max(previous / 2, min(previous, minimum))
        else:
            scale = min(1.0, previous * 2)
        if scale != previous:
            self.state["growth_scale"] = scale
            self.record("growth-scale", cycle=item["cycle"], previous=previous, scale=scale, reason=reason)

    def take_plan(self, training):
        """True once the attempt has a plan; False while waiting or after the cycle ended."""
        inbox = self.config["steer"]["inbox"]
        request = training.get("request")
        reply = None
        if request:
            path = os.path.join(inbox, "plan-%s.json" % request)
            steering_off = self.control()["steering"] == "off"
            # The arrival is the first poll that sees the reply, on this clock.
            arrived = training.get("reply_seen")
            if arrived is None and os.path.exists(path):
                arrived = training["reply_seen"] = self.clock()
            if arrived is None and not steering_off and self.clock() < training["plan_deadline"]:
                return False
            if arrived is not None and not steering_off and arrived < training["plan_deadline"]:
                reply = store.read_json(path, None)
            elif arrived is not None:
                # Steering was switched off, or the reply came after the deadline.
                self.record("plan-refused", cycle=training["cycle"],
                            reason="steering is off" if steering_off else "the reply came after the deadline")
            for name in ("plan-%s.json" % request,):
                try:
                    os.replace(os.path.join(inbox, name), os.path.join(training["dir"], "steer-reply.json"))
                except FileNotFoundError:
                    pass
            try:
                os.remove(os.path.join(self.config["steer"]["outbox"], "request-%s.json" % request))
            except FileNotFoundError:
                pass
        approved = self.training_sources()
        approved = {ident: approved[ident] for ident in self.prepared_sources(approved)}
        if not approved:
            # Approvals were withdrawn (or no shard is prepared) while the plan was pending.
            self.finish_training(training, "refused", "no approved data source has a prepared training shard")
            return False
        inspection = store.read_json(os.path.join(training["dir"], "inspection.json"), {})
        training["model_size"] = plans.model_size(inspection)
        history = self.planning_history()
        grow_blocked = plans.grow_block_reason(history, inspection, self.config["grow_min_attempts"])
        caps = self.attempt_caps(training)
        methods = self.round_methods(training, grow_blocked)
        source = "default"
        steering = {"model": None, "request_ids": []}
        chosen = None
        if isinstance(reply, dict) and reply.get("request") == request:
            self.take_search(reply)
            steer = reply.get("steering") if isinstance(reply.get("steering"), dict) else {}
            model = steer.get("model") if plans.model_id_ok(steer.get("model")) else None
            choice = self.control()["steering"]
            try:
                if choice not in plans.STEERING_WORDS and model != choice:
                    # The person switched the choice while another model answered.
                    raise plans.PlanError("the plan came from a model the steering choice does not name")
                chosen = plans.validate(reply.get("plan"), sources=approved, caps=caps,
                                        regions=plans.region_names(inspection),
                                        bounds=self.config["hyper_bounds"],
                                        assist_models=(model,) if model else (), methods=methods,
                                        grow_blocked=grow_blocked)
                source = "steering"
                steering = {"model": model,
                            "request_ids": [i for i in steer.get("request_ids", []) if isinstance(i, str)][:64]}
            except plans.PlanError as error:
                self.record("plan-refused", cycle=training["cycle"], reason=str(error))
        elif reply is not None:
            self.record("plan-refused", cycle=training["cycle"], reason="reply names another request")
        skipped_methods = set()
        while True:
            if chosen is None:
                try:
                    if not methods:
                        raise plans.PlanError(grow_blocked)
                    chosen = plans.validate(
                        plans.default_plan(training["cycle"], history, self.default_sources(approved, training),
                                           inspection, caps, methods,
                                           grow_min_attempts=self.config["grow_min_attempts"]),
                        sources=approved, caps=caps, regions=plans.region_names(inspection),
                        bounds=self.config["hyper_bounds"], methods=methods)
                except plans.PlanError as error:
                    # A refused fallback ends the cycle instead of failing every poll.
                    self.record("plan-refused", cycle=training["cycle"], reason="default plan: %s" % error)
                    self.finish_training(training, "refused", "the default plan was refused: %s" % str(error)[:300])
                    return False
            # The memory budget is the person's cap, read at launch: a control
            # change while gathering inputs can lower it. A plan cannot ask
            # for less, since the trainer refuses any attempt that needs more
            # than its budget and only ever uses what it needs.
            chosen["budget"]["memory_gb"] = self.memory_cap()
            try:
                if chosen["method"] == "grow":
                    chosen = self.fit_growth(training, chosen, source)
                chosen, changes = plans.fit_weight_space(chosen, inspection, self.config["hyper_bounds"])
            except plans.PlanError as error:
                method = chosen["method"]
                if method == "grow" and source == "steering":
                    self.record("plan-refused", cycle=training["cycle"], method=method, reason=str(error))
                else:
                    self.record("method-skipped", cycle=training["cycle"], method=method, reason=str(error))
                    skipped_methods.add(method)
                    if method == "grow":
                        grow_blocked = str(error)
                    methods = [m for m in self.round_methods(training, grow_blocked) if m not in skipped_methods] or [
                        m for m in plans.round_methods(self.config["methods"], None, grow_blocked=bool(grow_blocked))
                        if m not in skipped_methods]
                    if not methods:
                        self.finish_training(training, "out-of-budget", "%s. No other eligible method" % error)
                        return False
                chosen = None
                source = "default"
                steering = {"model": None, "request_ids": []}
                continue
            if changes:
                self.record("plan-shrunk", cycle=training["cycle"], method="weight-space", changes=changes,
                            memory_gb=chosen["budget"]["memory_gb"])
            break
        training["plan"] = chosen
        mix = training.get("method_mix")
        due = mix.get("due") if mix else None
        if grow_blocked and due and "grow" in due and "gradient" not in due and chosen["method"] == "gradient":
            training["mix_method"] = "grow"
        try:
            chosen["assist"] = self.with_teacher_assist(chosen)
        except plans.PlanError as error:
            self.finish_training(training, "refused", str(error))
            return False
        training["plan_source"] = source
        training["steering"] = steering
        store.write_json(os.path.join(training["dir"], "plan.json"), chosen)
        self.record("plan", cycle=training["cycle"], source=source, method=chosen["method"],
                    sources=[d["source"] for d in chosen["data"]], plan=chosen,
                    **({"growth": chosen["growth"]} if "growth" in chosen else {}))
        return True

    def default_sources(self, approved, training):
        """The approved sources a default plan may use: every source of
        people's text and the teacher shards whose provenance fits one
        recipe, one teacher model and at most MAX_REQUEST_IDS request IDs.
        The shards are taken in an order that turns with the cycle, so each
        one is used in turn; a shard without usable provenance is left out."""
        people, teachers = [], []
        for ident in sorted(approved):
            try:
                record = teacher_record(self.config, ident)
            except plans.PlanError as error:
                self.record("source-skipped", cycle=training["cycle"], source=ident, reason=str(error))
                continue
            (people if record is None else teachers).append((ident, record))
        if teachers:
            turn = training["cycle"] % len(teachers)
            teachers = teachers[turn:] + teachers[:turn]
        model, ids, kept = None, set(), []
        for ident, record in teachers:
            more = ids | set(record["request_ids"])
            if (model is not None and record["model"] != model) or len(more) > plans.MAX_REQUEST_IDS:
                continue
            model, ids = record["model"], more
            kept.append(ident)
        return {ident: approved[ident] for ident in sorted([i for i, _ in people] + kept)}

    def with_teacher_assist(self, chosen):
        """Teacher shards carry their model and request IDs into the recipe.

        A teacher source's provenance comes from its prepared shard
        (<train>/<source id>.json of kind "teacher", which names the model
        and the request IDs of the records kept), or else from
        <teacher_dir>/<source id>/provenance.json: {"teacher": [{"model",
        "request_ids"}]}, one model and at least one request ID. All IDs are
        kept, one record per model; a plan whose complete provenance is
        missing, malformed or does not fit the bounds is refused (PlanError),
        never cut or dropped.
        """
        merged = {}
        for record in chosen["assist"]:
            merged.setdefault(record["model"], []).extend(record["request_ids"])
        for item in chosen["data"]:
            record = teacher_record(self.config, item["source"])
            if record is not None:
                merged.setdefault(record["model"], []).extend(record["request_ids"])
        if len(merged) > plans.MAX_ASSIST:
            raise plans.PlanError("the recipe can record only one assisting model across steering and data sources")
        assist = [{"model": model, "request_ids": list(dict.fromkeys(ids))} for model, ids in merged.items()]
        if any(len(r["request_ids"]) > plans.MAX_REQUEST_IDS for r in assist):
            raise plans.PlanError("the assist provenance has more than %d request IDs" % plans.MAX_REQUEST_IDS)
        return assist

    def take_search(self, reply):
        """The one read-only tool: a dataset search the daemon runs itself,
        and proposals checked against its latest results."""
        if self.search is None:
            return
        results = self.state.get("search_results") or []
        proposals = reply.get("propose")
        if isinstance(proposals, list) and results:
            entries = []
            for proposal in proposals[:4]:
                try:
                    entries.append(registry.proposal_entry(self.search, proposal, results))
                except (registry.SourceError, OSError, ValueError) as error:
                    self.record("proposal-refused", reason=str(error)[:300])
            try:
                added = registry.add_pending(self.contributor, entries)
            except registry.LockBusy:
                added = []
            if added:
                self.record("sources-pending", added=added, origin="proposed-by-agent")
        query = (reply.get("search") or {}).get("query") if isinstance(reply.get("search"), dict) else None
        if query is not None:
            try:
                self.state["search_results"] = self.search.search(query)
                self.record("search", query=query, results=len(self.state["search_results"]))
            except (registry.SourceError, OSError, ValueError) as error:
                self.record("search-refused", reason=str(error)[:300])

    def attempt_caps(self, training):
        caps = self.config["caps"]
        left = training["window"] - self.clock() - self.config["evaluate_reserve_seconds"]
        return {"seconds": int(max(1, min(caps["seconds"], left))), "steps": int(caps["steps"]),
                "memory_gb": self.memory_cap()}

    def trainer_json(self, args, directory, name, timeout=900):
        command = self.trainer_command(args)
        try:
            done = self.runner(command, capture_output=True, timeout=timeout, env=self.config["trainer_env"],
                               stdin=subprocess.DEVNULL)
        except (OSError, subprocess.TimeoutExpired) as error:
            self.record("trainer-error", step=name, reason=str(error)[:300])
            return None
        with open(os.path.join(directory, "%s.err" % name), "wb") as handle:
            handle.write(done.stderr[-self.config["limits"]["output_bytes"]:])
        if done.returncode != 0:
            self.record("trainer-error", step=name, exit=done.returncode)
            return None
        try:
            return json.loads(done.stdout)
        except ValueError:
            self.record("trainer-error", step=name, reason="no JSON reply")
            return None

    def trainer_command(self, args):
        return list(self.config["trainer"]) + args + ["--nacre", self.config["nacre"]]

    def launch(self, training, args, name):
        directory = training["dir"]
        out = open(os.path.join(directory, "%s.out" % name), "wb")
        err = open(os.path.join(directory, "%s.err" % name), "wb")
        try:
            proc = self.popen(self.trainer_command(args), stdout=out, stderr=err,
                              stdin=subprocess.DEVNULL, env=self.config["trainer_env"], start_new_session=True)
        finally:
            out.close()
            err.close()
        self.procs[proc.pid] = proc
        training["pid"] = proc.pid
        training["launched"] = self.clock()
        training["paused_base"] = training.get("paused_seconds", 0.0)
        return proc

    def running_seconds(self, training):
        """Time since launch, less the pauses of this process."""
        paused = training.get("paused_seconds", 0.0) - training.get("paused_base", 0.0)
        return self.clock() - training["launched"] - paused

    def poll(self, training):
        proc = self.procs.get(training.get("pid"))
        if proc is None:
            return -1
        return proc.poll()

    def stop_training(self, why):
        training = self.state.get("training")
        if training and training.get("pid"):
            self.end_process(training)
            self.finish_training(training, "interrupted", why)
            self.save()

    def end_process(self, training):
        pid = training.get("pid")
        proc = self.procs.pop(pid, None)
        if pid:
            group_signal(pid, signal.SIGCONT)
            group_signal(pid, signal.SIGTERM)
        if proc is not None:
            try:
                proc.wait(timeout=30)
            except subprocess.TimeoutExpired:
                group_signal(pid, signal.SIGKILL)
                proc.wait()
        training["pid"] = None

    def handle_pause(self, training, busy):
        if training.get("pid") is None:
            return False
        if busy and not training["paused"]:
            if self.config["pause_mode"] == "end":
                self.end_process(training)
                self.finish_training(training, "interrupted", "paused: the inference service is busy")
                return True
            group_signal(training["pid"], signal.SIGSTOP)
            training["paused"] = True
            training["paused_at"] = self.clock()
            self.record("pause", cycle=training["cycle"])
        elif not busy and training["paused"]:
            group_signal(training["pid"], signal.SIGCONT)
            training["paused"] = False
            training["paused_seconds"] += self.clock() - training.get("paused_at", self.clock())
            self.record("resume", cycle=training["cycle"])
        return False

    def advance_training(self):
        control = self.control()
        training = self.state.get("training")
        if not control["run"]:
            if training:
                if training.get("pid"):
                    self.end_process(training)
                self.finish_training(training, "interrupted", "stopped from control.json")
            self.set_state("stopped", "control.json run is false")
            return
        busy = self.busy()
        if training is None:
            if busy:
                self.set_state("paused", "the inference service is busy")
                return
            self.start_cycle(control)
            training = self.state.get("training")
            if training is None:
                return
        if training.get("pid") and self.handle_pause(training, busy):
            return
        if training.get("paused"):
            self.set_state("paused", "the inference service is busy")
            return
        phase = training["phase"]
        if phase == "planning":
            self.set_state("training")
            if busy:
                self.set_state("paused", "the inference service is busy")
                return
            if not self.take_plan(training):
                return
            if training["plan"]["method"] not in self.config["methods"]:
                # Checked once more right before any trainer process starts.
                self.finish_training(training, "refused", "method %s is not allowed on this machine"
                                     % training["plan"]["method"])
                return
            if self.attempt_caps(training)["seconds"] < self.config["min_attempt_seconds"]:
                self.finish_training(training, "out-of-budget", "too little time before the window")
                return
            training["phase"] = "training"
            plan = dict(training["plan"])
            caps = self.attempt_caps(training)
            plan["budget"] = {**plan["budget"],
                              "seconds": min(plan["budget"]["seconds"], caps["seconds"]),
                              "steps": min(plan["budget"]["steps"], caps["steps"])}
            training["plan"] = plan
            store.write_json(os.path.join(training["dir"], "plan.json"), plan)
            try:
                sources = self.write_trainer_sources(training)
            except ConfigError as error:
                self.finish_training(training, "refused", str(error))
                return
            self.launch(training, ["attempt", "--node", self.config["data"], "--plan",
                                   os.path.join(training["dir"], "plan.json"), "--out",
                                   os.path.join(training["dir"], "out"), "--sources", sources], "attempt")
            self.record("attempt", cycle=training["cycle"], seconds=plan["budget"]["seconds"])
            return
        if phase == "training":
            self.set_state("training")
            code = self.poll(training)
            if code is None:
                limit = training["plan"]["budget"]["seconds"] * 1.1 + 120
                if self.running_seconds(training) > limit:
                    self.end_process(training)
                    self.finish_training(training, "out-of-budget", "the attempt overran its budget")
                return
            training["pid"] = None
            self.cut_outputs(training, "attempt")
            if code != 0:
                outcome = TRAINER_EXIT.get(code, "failed")
                self.finish_training(training, outcome, "trainer attempt exited %d" % code)
                return
            training["phase"] = "trained"
            phase = "trained"
        if phase == "trained":
            if busy:
                self.set_state("paused", "the inference service is busy")
                return
            payload = os.path.join(training["dir"], "out", "edit-payload.nbe")
            if not os.path.isfile(payload):
                self.finish_training(training, "failed", "the attempt wrote no edit payload")
                return
            # The exact check looks up a completed build of this payload at the
            # head: provision it and run the inert build first.
            try:
                self.provision(training)
                reply = self.node.call("work", "build", "--agent", self.agent_json())
            except (RuntimeError, OSError, subprocess.TimeoutExpired) as error:
                self.finish_training(training, "failed", "provision before evaluate: %s" % str(error)[:300])
                return
            training["build_job"] = reply["job_id"]
            training["built_at"] = self.head["height"]
            training["phase"] = "prebuild"
            self.record("build", cycle=training["cycle"], payload=training["payload"]["id"], before="evaluate")
            return
        if phase == "prebuild":
            self.set_state("evaluating")
            job = self.node.job(training["build_job"])
            if job["state"] in ("queued", "running", "paused"):
                return
            if job["state"] != "complete":
                self.finish_training(training, "failed", "work build before evaluate ended %s" % job["state"])
                return
            payload = os.path.join(training["dir"], "out", "edit-payload.nbe")
            args = ["evaluate", "--node", self.config["data"], "--payload", payload,
                    "--heldout", self.config["heldout"], "--seq-len", str(self.config["evaluate_seq_len"]),
                    "--windows", str(self.config["evaluate_windows"])]
            device = training["plan"]["hyper"].get("device")
            if device:
                args += ["--device", device]
            if self.config["provision"] == "builtin":
                # The grant already names this payload; the flag keeps the
                # trainer's own build step allowed.
                args.append("--approve-build")
            training["phase"] = "evaluating"
            self.set_state("evaluating")
            self.launch(training, args, "evaluate")
            self.record("evaluate", cycle=training["cycle"])
            return
        if phase == "evaluating":
            self.set_state("evaluating")
            code = self.poll(training)
            if code is None:
                if self.running_seconds(training) > self.config["evaluate_reserve_seconds"] * 2 + 600:
                    self.end_process(training)
                    self.finish_training(training, "failed", "evaluate did not finish")
                return
            training["pid"] = None
            self.cut_outputs(training, "evaluate")
            if code != 0:
                self.finish_training(training, TRAINER_EXIT.get(code, "failed"), "trainer evaluate exited %d" % code)
                return
            try:
                with open(os.path.join(training["dir"], "evaluate.out"), "rb") as handle:
                    reply = json.loads(handle.read())
            except (OSError, ValueError):
                self.finish_training(training, "failed", "evaluate wrote no JSON reply")
                return
            passed, reasons, figures = gate.decide(reply, self.config["evaluate_fields"], self.config["margin"])
            training["figures"] = figures
            training["gate_passed"] = passed
            self.record("gate", cycle=training["cycle"], passed=passed, reasons=reasons, figures=figures)
            if training["plan"]["method"] == "grow" and figures["valid"]:
                self.adjust_growth_scale(training, "the grown candidate passed the local check")
                training["local_check_passed"] = True
            if not passed:
                fields = {**gate.FIELDS, **self.config["evaluate_fields"]}
                detail = gate.pick(reply, fields["detail"])
                charge_refused = (training["plan"]["method"] == "grow"
                                  and gate.pick(reply, fields["valid"]) is False
                                  and gate.pick(reply, fields["skipped"]) is not True
                                  and isinstance(detail, str) and plans.GROW_CHARGE_REFUSAL in detail.lower())
                if charge_refused:
                    self.adjust_growth_scale(training, "the local check refused growth because "
                                             + plans.GROW_CHARGE_REFUSAL, refused=True)
                    self.finish_training(training, "no-gain", plans.GROW_CHARGE_REFUSAL)
                else:
                    self.finish_training(training, "gate-failed", "; ".join(reasons))
                return
            training["phase"] = "ready"
            training["ready_at"] = self.clock()
            phase = "ready"
        if phase == "ready":
            self.set_state("waiting-window")
            if self.state.get("submission"):
                if self.clock() - training["ready_at"] > self.config["max_ready_seconds"]:
                    self.finish_training(training, "stale-base", "the author's turn stayed busy too long")
                return
            if self.model_digest() != training["model"]:
                self.finish_training(training, "stale-base", "the model changed since the attempt started")
                return
            self.state["submission"] = {
                "cycle": training["cycle"], "phase": "build", "dir": training["dir"], "plan": training["plan"],
                "plan_source": training["plan_source"], "steering": training["steering"],
                "figures": training["figures"], "model": training["model"], "commit_attempts": 0,
                "model_size": training.get("model_size"), "gate_passed": True,
                "local_check_passed": training.get("local_check_passed", False),
                "mix_method": training.get("mix_method", training["plan"]["method"]),
            }
            self.state["training"] = None
            self.record("submit", cycle=training["cycle"])

    def cut_outputs(self, training, name):
        for suffix in ("out", "err"):
            store.keep_tail(os.path.join(training["dir"], "%s.%s" % (name, suffix)),
                            self.config["limits"]["output_bytes"])

    def history_entry(self, item, submitted, why, verdict=None, network=None):
        plan = item.get("plan") or {}
        figures = item.get("figures") or {}
        before, after = figures.get("heldout_before"), figures.get("heldout_after")
        network = network or {}
        deadline = item.get("deadline")
        return {
            "time": int(self.clock() * 1000), "cycle": item.get("cycle"),
            "trial": ({"anchor": deadline["anchor"], "start": int(deadline["start"]),
                       "last": int(deadline["last"])} if deadline else None),
            "method": plan.get("method"), "data": plan.get("data"), "rationale": plan.get("rationale"),
            "model_size": item.get("model_size"), "gate_passed": item.get("gate_passed"),
            "mix_method": item.get("mix_method", plan.get("method")),
            "plan_source": item.get("plan_source"),
            "steering_model": (item.get("steering") or {}).get("model"),
            "exam_gain": figures.get("gain"), "floor": figures.get("floor"),
            "heldout_change": (after - before) if before is not None and after is not None else None,
            "submitted": submitted, "why": why, "verdict": verdict,
            "gain": network.get("gain"), "award": network.get("award"),
            "burn": network.get("burn") if network.get("burn") is not None else item.get("burn"),
            "fees": network.get("fees") if network.get("fees") is not None else item.get("fee"),
            "commit": item.get("commit"),
            "outcome": item.get("outcome"),
            **({"growth": plan["growth"]} if "growth" in plan else {}),
        }

    def finish_training(self, training, outcome, why):
        training["outcome"] = outcome
        self.append_history(self.history_entry(training, False, why))
        self.record("finish", cycle=training["cycle"], outcome=outcome, why=why)
        self.state["training"] = None
        self.save()
        self.prune()

    def prune(self):
        root = os.path.join(self.work, "attempts")
        keep = self.config["limits"]["keep_attempts"]
        try:
            names = sorted(os.listdir(root))
        except FileNotFoundError:
            return
        busy = {os.path.basename(item["dir"]) for item in (self.state.get("training"), self.state.get("submission"))
                if item and item.get("dir")}
        for name in names[:-keep] if keep else names:
            if name not in busy:
                shutil.rmtree(os.path.join(root, name), ignore_errors=True)

    # ---- submission ----------------------------------------------------

    def node_signs(self):
        """True unless the config names external signer commands."""
        return not self.config["signer"].get("commit")

    def filing_budget(self, account):
        """The request budget of a node-signed filing. It adds no limit of
        its own: the grant in training/policy.json bounds every filing."""
        return {"account": account, "key_id": 0, "requests": (1 << 32) - 1,
                "expiry": str(self.config["budget_expiry"]), "fee_cap": str((1 << 128) - 1),
                "spend_cap": "0"}

    def node_signed_calls(self, submission, prepared):
        """The work commit arguments of a commitment the node signed."""
        commit = prepared.get("commit") or {}
        if not prepared.get("authority") or not commit.get("id"):
            raise RuntimeError("work commit-prepare returned no node signature")
        calls = {"commit": commit["id"], "commit_ref": commit, "prepared": prepared["prepared"],
                 "authority": prepared["authority"], "register_by": prepared["register_by"],
                 "budget": self.filing_budget(prepared["author"])}
        store.write_json(os.path.join(submission["dir"], "calls-commit.json"), calls)
        return calls

    def signer(self, phase, submission, extra, timeout=1800):
        state = os.path.join(submission["dir"], "contributor-state.json")
        env = dict(os.environ)
        env.update({"NACRE_CONTRIBUTOR_STATE": state,
                    "NACRE_CONTRIBUTOR_TRAINING": os.path.join(self.config["data"], "training"),
                    "NACRE_CONTRIBUTOR_DATA": self.config["data"], **extra})
        session = self.config["signer"].get("session")
        if session:
            env["NACRE_CONTRIBUTOR_SESSION"] = "%d:%s" % (session["key_id"], session["seed"])
        try:
            done = self.runner(self.config["signer"][phase], capture_output=True, env=env,
                               timeout=max(30, min(1800, timeout)), stdin=subprocess.DEVNULL)
        except subprocess.TimeoutExpired:
            raise RuntimeError("the %s signer did not finish in time" % phase) from None
        text = done.stdout.decode(errors="replace")
        calls = calls_line(text)
        if calls is None:
            raise RuntimeError("the %s signer printed no CALLS line (exit %d)" % (phase, done.returncode))
        store.write_json(os.path.join(submission["dir"], "calls-%s.json" % phase), calls)
        return calls

    def provision(self, submission):
        payload_path = os.path.join(submission["dir"], "out", "edit-payload.nbe")
        with open(payload_path, "rb") as handle:
            data = handle.read()
        ident = payload_id(data)
        submission["payload"] = {"id": ident, "bytes": len(data)}
        provision = self.config["provision"]
        if provision == "builtin":
            training = os.path.join(self.config["data"], "training")
            store.write_atomic(os.path.join(training, "build-%s.nbe" % ident), data)
            policy_path = os.path.join(training, "policy.json")
            policy = store.read_json(policy_path, None)
            if not isinstance(policy, dict):
                raise RuntimeError("training/policy.json is missing: the owner provisions the grant")
            grants = [g for g in policy.get("grants", []) if g.get("principal") == self.config["principal"]]
            if len(grants) != 1:
                raise RuntimeError("training/policy.json needs exactly one grant for the principal")
            grants[0]["build_payload"] = list(bytes.fromhex(ident))
            store.write_json(policy_path, policy)
        else:
            done = self.runner(list(provision) + [payload_path, ident], capture_output=True, timeout=600,
                               stdin=subprocess.DEVNULL)
            if done.returncode != 0:
                raise RuntimeError("the provision command exited %d" % done.returncode)
        return ident

    def agent_json(self):
        account = job_account(self.config["principal"])
        # Size the request from the node's remaining work allowance: refuse only
        # when the person's approved requests are used up, and otherwise send
        # the largest count so that the node applies the person's ceiling alone.
        try:
            approval = self.node.call("node", "principal").get("work_approval")
        except nodes.NodeError:
            approval = None
        if approval is not None and int(approval.get("requests_remaining", 1)) < 1:
            raise RuntimeError("the approved work requests are used up: the owner raises them in the grant")
        budget = {"account": account, "key_id": 0, "requests": 4294967295,
                  "expiry": str(self.config["budget_expiry"]), "fee_cap": "0", "spend_cap": "0"}
        return json.dumps({"source": {"head": True}, "profile": "inert", "budget": budget, "signals": 0},
                          separators=(",", ":"))

    def finish_submission(self, submission, submitted, why, verdict=None, network=None, outcome=None):
        submission["outcome"] = outcome or ("missed" if submitted else "not-registered")
        if outcome == "landed" and not submission.get("local_check_passed"):
            self.adjust_growth_scale(submission, "the grown candidate landed")
        self.append_history(self.history_entry(submission, submitted, why, verdict, network))
        self.record("verdict", cycle=submission["cycle"], outcome=submission["outcome"], verdict=verdict,
                    why=why, network=network or {})
        self.state["submission"] = None
        self.save()
        self.prune()

    def advance_submission(self):
        submission = self.state.get("submission")
        if not submission:
            return
        height = self.head["height"]
        phase = submission["phase"]
        if phase in ("build", "building", "prepare", "signed") and not self.control()["run"]:
            # Nothing is filed yet: a stop ends it. Filed commitments stay tracked.
            if phase == "signed" and self.adopt_filed(submission):
                return
            self.finish_submission(submission, False, "stopped from control.json", outcome="interrupted")
            return
        try:
            if phase == "build":
                if self.model_digest() != submission["model"]:
                    self.finish_submission(submission, False, "the model changed before registration",
                                           outcome="stale-base")
                    return
                self.provision(submission)
                reply = self.node.call("work", "build", "--agent", self.agent_json())
                submission["build_job"] = reply["job_id"]
                # The build pins the head it starts at; its receipt names that block.
                submission["built_at"] = height
                submission["phase"] = "building"
                self.record("build", cycle=submission["cycle"], payload=submission["payload"]["id"])
                return
            if phase == "building":
                job = self.node.job(submission["build_job"])
                if job["state"] in ("queued", "running", "paused"):
                    return
                if job["state"] != "complete":
                    self.finish_submission(submission, False, "work build ended %s" % job["state"],
                                           outcome="failed")
                    return
                submission["phase"] = "prepare"
                phase = "prepare"
            if phase == "prepare":
                self.set_state("waiting-window")
                ref = nodes.Node.ref("EditPayload", submission["payload"]["id"], submission["payload"]["bytes"])
                stale = submission.get("built_at") is not None and submission["built_at"] != height
                if not stale:
                    try:
                        prepared = self.node.commit_prepare(ref, sign=self.node_signs())
                    except nodes.NodeError as error:
                        if error.code == "busy":
                            # After a restart the turn may be held by this
                            # submission's own earlier filing.
                            self.adopt_filed(submission)
                            return
                        if error.code != "not-found":
                            raise
                        stale = True
                if stale:
                    # The build receipt names an exact block: rebuild at the
                    # current head (the model is checked again) or retire.
                    if self.adopt_filed(submission):
                        return
                    submission["rebuilds"] = submission.get("rebuilds", 0) + 1
                    self.record("rebuild", cycle=submission["cycle"], built_at=submission.get("built_at"),
                                head=height)
                    if submission["rebuilds"] > self.config["commit_attempts"]:
                        self.finish_submission(submission, False, "the build receipt went stale %d times" % (
                            submission["rebuilds"] - 1), outcome="not-registered")
                    else:
                        submission["phase"] = "build"
                    return
                if not self.control()["run"]:
                    self.finish_submission(submission, False, "stopped from control.json", outcome="interrupted")
                    return
                prepared_path = os.path.join(submission["dir"], "prepared.json")
                store.write_json(prepared_path, {"ok": True, "data": prepared})
                submission["deadline"] = prepared["deadline"]
                submission["register_by"] = nodes.number(prepared["register_by"])
                if self.node_signs():
                    calls = self.node_signed_calls(submission, prepared)
                else:
                    calls = self.signer("commit", submission, {"NACRE_CONTRIBUTOR_PREPARED": prepared_path},
                                        timeout=self.blocks_left(submission["register_by"], height))
                submission["commit"] = calls["commit"]
                submission["phase"] = "signed"
                self.record("signed", cycle=submission["cycle"], commit=calls["commit"],
                            start=prepared["deadline"]["start"], register_by=submission["register_by"])
                phase = "signed"
            if phase == "signed":
                calls = store.read_json(os.path.join(submission["dir"], "calls-commit.json"))
                if not self.control()["run"]:
                    self.finish_submission(submission, False, "stopped from control.json", outcome="interrupted")
                    return
                try:
                    receipt = self.node.commit(json.dumps(calls["commit_ref"], separators=(",", ":")),
                                               json.dumps(calls["budget"], separators=(",", ":")),
                                               calls["prepared"], calls["authority"])
                except nodes.NodeError as error:
                    if self.adopt_filed(submission):
                        return
                    if error.code in AMBIGUOUS:
                        # The node may hold this exact signed record. Retry the
                        # same bytes (idempotent by signed ID) while the window
                        # is open; afterwards release status decides. A fresh
                        # preparation would orphan a filing the node still has.
                        self.record("commit-unconfirmed", cycle=submission["cycle"], code=error.code)
                        if height > submission["register_by"]:
                            submission["phase"] = "filed"
                            self.save()
                        return
                    submission["commit_attempts"] += 1
                    self.record("commit-refused", cycle=submission["cycle"], code=error.code)
                    if submission["commit_attempts"] >= self.config["commit_attempts"]:
                        self.finish_submission(submission, False, "work commit refused: %s" % error.code,
                                               outcome="not-registered")
                    else:
                        submission["phase"] = "prepare"
                    return
                submission["phase"] = "filed"
                self.save()
                self.record("filed", cycle=submission["cycle"], receipt=receipt)
                self.set_state("submitted")
                return
            if phase == "filed":
                self.set_state("submitted")
                try:
                    status = self.node.release_status(submission["commit"])
                except nodes.NodeError as error:
                    if height > submission["register_by"] + self.config["verdict_grace_blocks"]:
                        self.finish_submission(submission, False, "no registration by height %d (%s)" % (
                            submission["register_by"], error.code), verdict="missed-window",
                            outcome="not-registered")
                        return
                    raise
                registered = (status.get("registration") or {}).get("registered")
                if registered not in (None, "0", 0):
                    submission["phase"] = "registered"
                    submission["burn"] = (status.get("registration") or {}).get("burn")
                    submission["fee"] = status.get("fee")
                    self.record("registered", cycle=submission["cycle"], height=registered)
                elif height > submission["register_by"]:
                    self.finish_submission(submission, False, "not included by height %d" % submission["register_by"],
                                           verdict="missed-window", outcome="not-registered")
                return
            deadline = submission["deadline"]
            first, last = nodes.number(deadline["first"]), nodes.number(deadline["last"])
            if phase == "registered":
                self.set_state("submitted")
                if height < first - 1:
                    return
                if height > last - 1:
                    self.finish_submission(submission, True, "the opening was not signed before %d" % (last - 1),
                                           verdict="missed-window", outcome="missed")
                    return
                if not self.node_signs():
                    self.signer("opening", submission, {}, timeout=self.blocks_left(last - 1, height))
                submission["phase"] = "opened"
                phase = "opened"
            if phase == "opened":
                if height > last - 1:
                    # A reveal the node accepted may have lost its reply: the
                    # verdict comes from release status, not from this phase.
                    submission["phase"] = "revealed"
                    self.record("reveal-unconfirmed", cycle=submission["cycle"], height=height)
                    return
                compact = lambda value: json.dumps(value, separators=(",", ":"))
                opening = None
                try:
                    if self.node_signs():
                        # The node builds and signs the opening from its own
                        # archive. Until the draw is checked and its delay proof
                        # ready it answers missing-data or busy, and this retries.
                        filed = store.read_json(os.path.join(submission["dir"], "calls-commit.json"))
                        reply = self.node.reveal_commit(submission["commit"], compact(filed["budget"]))
                        opening = (reply or {}).get("id")
                    else:
                        calls = store.read_json(os.path.join(submission["dir"], "calls-opening.json"))
                        opening = calls.get("opening")
                        self.node.reveal(compact(calls["opening_ref"]), compact(calls["payload"]),
                                         compact(calls["budget"]))
                except nodes.NodeError as error:
                    if error.code != "filing-in-progress":
                        # An unconfirmed reveal retries the same opening next step.
                        raise
                    # The node already holds this disclosure: never disclose twice.
                    self.record("reveal-unconfirmed", cycle=submission["cycle"], height=height, code=error.code)
                submission["phase"] = "revealed"
                self.save()
                self.record("revealed", cycle=submission["cycle"], opening=opening)
                return
            if phase == "revealed":
                self.set_state("submitted")
                if height < last:
                    return
                try:
                    status = self.node.release_status(submission["commit"])
                except nodes.NodeError as error:
                    if height >= last + self.config["verdict_grace_blocks"]:
                        self.finish_submission(submission, True, "no status by height %d (%s)" % (height, error.code),
                                               verdict="missed-window", outcome="missed")
                        return
                    raise
                # The canonical outcome decides; the private measurement only
                # adds detail (it is optional).
                measured = status.get("measured") or {}
                canonical = status.get("phase")
                final = canonical in ("landed", "forfeited", "cancelled", "opening-missing")
                if not final and height < last + self.config["verdict_grace_blocks"]:
                    return
                network = self.network_result(submission, status)
                if canonical == "landed":
                    self.finish_submission(submission, True, "accepted", verdict="accepted", network=network,
                                           outcome="landed")
                elif canonical == "opening-missing":
                    self.finish_submission(submission, True, "the opening is missing on chain",
                                           verdict="missed-window", network=network, outcome="missed")
                elif final or (measured and not measured.get("accepted")):
                    self.finish_submission(submission, True, measured.get("refusal") or canonical or "not accepted",
                                           verdict="rejected", network=network, outcome="missed")
                else:
                    self.finish_submission(submission, True, "no outcome by height %d (%s)" % (height, canonical),
                                           verdict="missed-window", network=network, outcome="missed")
                return
        except nodes.NodeError as error:
            self.record("node-error", cycle=submission["cycle"], phase=phase, code=error.code)
        except (RuntimeError, OSError, KeyError, ValueError, TypeError) as error:
            self.record("submission-error", cycle=submission["cycle"], phase=phase, reason=str(error)[:300])
            if phase in ("build", "building", "prepare"):
                self.finish_submission(submission, False, str(error)[:300], outcome="failed")

    def blocks_left(self, height_limit, height):
        """Seconds until the head passes HEIGHT_LIMIT at the observed block rate."""
        return (height_limit - height + 1) * self.block_seconds()

    def adopt_filed(self, submission):
        """True if the node already holds this submission's signed commitment."""
        calls = store.read_json(os.path.join(submission["dir"], "calls-commit.json"), None)
        if not isinstance(calls, dict) or not calls.get("commit"):
            return False
        try:
            status = self.node.release_status(calls["commit"])
        except nodes.NodeError:
            return False
        prepared = (store.read_json(os.path.join(submission["dir"], "prepared.json"), None) or {}).get("data")
        if not isinstance(status, dict) or not status.get("registration") or not isinstance(prepared, dict):
            return False
        submission["deadline"] = prepared["deadline"]
        submission["register_by"] = nodes.number(prepared["register_by"])
        submission["commit"] = calls["commit"]
        submission["phase"] = "filed"
        self.save()
        self.record("filed", cycle=submission["cycle"], adopted=True)
        return True

    def network_result(self, submission, status):
        measured = status.get("measured") or {}
        network = {"gain": measured.get("accepted_gain") or measured.get("gain"),
                   "burn": (status.get("registration") or {}).get("burn", submission.get("burn")),
                   "fees": status.get("fee", submission.get("fee")), "award": None,
                   "required_gain": measured.get("required_gain"), "demand": measured.get("demand")}
        try:
            for metric in self.node.results(submission["commit"]):
                name = metric.get("name")
                if name == "public.payment":
                    network["award"] = metric.get("value")
                elif name == "registration-burn":
                    network["burn"] = metric.get("value")
                elif name == "public.gain" and network["gain"] is None:
                    network["gain"] = metric.get("value")
        except nodes.NodeError:
            pass
        return network
