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
from decimal import Decimal

from . import catalog as exam, chat, distill, evidence, filing, gate, inputs, node as nodes, plan as plans, self_teach, sources as registry, steer, store

TRAINER_EXIT = {0: "ok", 2: "refused", 3: "out-of-budget", 4: "no-gain"}
# Filing replies that leave open whether the node holds the signed record.
AMBIGUOUS = ("filing-unconfirmed", "filing-in-progress", "timeout", "no-reply")
STATES = ("training", "evaluating", "waiting", "waiting-window", "submitted", "paused", "stopped", "error")
PAUSE_TIMEOUT = 10
# One plain next step per finished attempt or filing, by outcome.
NEXT_STEPS = {
    "no-gain": "A new plan will try other data, settings or methods.",
    "gate-failed": "A new plan will train on the next attempt.",
    "refused": "Training waits until the inputs, method or authority allow it.",
    "out-of-budget": "The next attempt waits for budget or uses a plan that fits.",
    "failed": "The next cycle starts a fresh attempt.",
    "interrupted": "Training resumes when the service runs again.",
    "stale-base": "A new plan will train on the current parent.",
    "not-registered": "A new plan will train on the next attempt.",
    "missed": "A new plan will train on the next attempt.",
    "landed": "The next cycle trains on the new model.",
}
# The plain reason of a measured refusal. The node's `unpaid-growth` is the
# failure 13 calls `growth-charge`; both map once to the same reason.
REFUSAL_REASONS = {
    "guard": "A regression check failed.",
    "negative-gain": "Measured quality fell.",
    "no-gain": "Flat quality lacked a qualifying size reduction.",
    "unpaid-growth": "The gain did not cover the added size.",
    "growth-charge": "The gain did not cover the added size.",
    "below-required-gain": "Net gain missed the per-edit threshold.",
    "below-demand": "Total block gain fell short.",
}
GROWTH_REFUSALS = ("unpaid-growth", "growth-charge")


def refusal_reason(status):
    """(plain reason, refusal label or None) of a terminal non-landing status."""
    phase = status.get("phase")
    measured = status.get("measured") if isinstance(status.get("measured"), dict) else {}
    label = measured.get("refusal") if measured.get("accepted") is False else None
    if phase == "cancelled":
        return "The trial was cancelled before release.", None
    if label in REFUSAL_REASONS:
        return REFUSAL_REASONS[label], label
    return "The edit was omitted and the cause is unknown.", None


# Refusals of a checked result that say nothing about its quality: the
# result is kept, rebuilt and rechecked at the current head and filed again.
KEEP_CODES = ("busy", "unavailable", "missing-data", "filing-unconfirmed", "timeout", "no-reply")
# Typed preparation refusals that wait for another head or a relevant change.
KEY_WAIT = "Waiting for an installed session key with training permissions."
SIGN_WAIT = ("human-action-required", "limit-exceeded", "busy", "unverified", "not-authorized",
             "permission-denied", "insufficient-funds", "expired", "unauthenticated", "missing-data", "unavailable")
# Replies that leave a job read open: retry the read only.
READ_RETRY = ("busy", "in-progress", "timeout", "no-reply", "bad-reply", "unavailable", "missing-data",
              "filing-in-progress", "filing-unconfirmed")
# FilingRecovery states of a signed record (work commit-prepare --recover).
RECOVERED_REGISTERED = ("registered", "disclosed", "disclosed-direct-access")
RECOVERED_HELD = ("pending", "pending-direct-access", "unconfirmed")
# A measured refusal that establishes a quality failure of the landed candidate.
QUALITY_REFUSALS = ("guard", "negative-gain", "no-gain", "unpaid-growth", "growth-charge", "below-required-gain")
TERMINAL_PHASES = ("landed", "forfeited", "cancelled")
OPENING_PHASES = ("release-window", "landing-parent", "draw-changed")
WAITING_PHASES = ("waiting-for-burial", "blocked", "awaiting-parent", "parent-result")
TEACHER_RELEASE = ("filed", "registered", "opened", "revealed")
HISTORY_LINES = 1000
STATUS_HISTORY = 200


def attempt_output(item, *names):
    """A file of the attempt's current candidate: the trained or the compact export."""
    return os.path.join(item["dir"], item.get("output", "out"), *names)


class ConfigError(ValueError):
    pass


class KeepResult(Exception):
    """A completed result refused for a reason other than its quality: keep it."""


class TeacherRunWait(Exception):
    """Recheck the node before dispatch without charging an attempt or rebuild."""


class SizeRefusal(ConfigError):
    """The node refused this unsigned candidate for its payload size (typed too-large)."""


def bounded_reason(text):
    """One printable journal line of at most 300 UTF-8 bytes."""
    line = " ".join("".join(c if c.isprintable() else " " for c in text[:300]).split())
    return line.encode()[:300].decode(errors="ignore")


def node_reason(operation, code, message):
    """Keep only the operation, typed code and one bounded line of node text."""
    if not isinstance(code, str) or len(code) > 64 or not nodes.CODE.fullmatch(code):
        code = "unknown"
    if not isinstance(message, str):
        message = ""
    return bounded_reason("%s (%s) %s" % (operation, code, message[:300]))


def node_refusal(error, fallback):
    operation = error.operation if error.operation in nodes.STANDING_OPERATIONS else fallback
    return node_reason(operation, error.code, str(error).removeprefix(error.code + ": "))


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
    "self_teach": None,
    "fetched": None,
    # The methods this machine may train with (null: every method), and an
    # optional minimum share per group of them over the recent attempts.
    "methods": None,
    "method_mix": None,
    "grow_min_attempts": plans.GROW_MIN_ATTEMPTS,
}


def load_config(path):
    with open(path) as handle:
        encoded = handle.read()
    raw = store.decode_json(encoded)
    section = raw.get("self_teach") if isinstance(raw, dict) else None
    if isinstance(section, dict) and isinstance(section.get("heldout_fraction"), float):
        section["heldout_fraction"] = json.loads(encoded, parse_float=str)["self_teach"]["heldout_fraction"]
    return make_config(raw, os.path.dirname(os.path.abspath(path)))


def make_config(raw, base="."):
    if not isinstance(raw, dict):
        raise ConfigError("daemon configuration must be an object")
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
    if not isinstance(config["caps"], dict) or not isinstance(config["limits"], dict):
        raise ConfigError("caps and limits must be objects")
    for key in ("seconds", "steps"):
        if type(config["caps"].get(key)) is not int or config["caps"][key] < 1:
            raise ConfigError("caps.%s must be a positive integer" % key)
    memory = config["caps"].get("memory_gb")
    if gate._float(memory) is None or memory <= 0:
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
    verified = provision in ("teacher", "fetched")
    if not verified and provision != "builtin" and not (isinstance(provision, list) and provision):
        # The owner decides how a payload reaches the grant: "builtin" lets the
        # loop set build_payload in training/policy.json, a command does it
        # the owner's own way.
        raise ConfigError('provision is "builtin", "teacher", "fetched" or a command list')
    if config["pause_mode"] not in ("stop", "end"):
        raise ConfigError("pause_mode is stop or end")
    try:
        # Verified modes intersect the configured methods with the grant.
        config["methods"] = plans.check_methods(
            config["methods"] if config["methods"] is not None
            else ["weight-space", "gradient"] if verified else list(plans.METHODS))
        config["method_mix"] = plans.check_mix(config["method_mix"], config["methods"])
    except plans.PlanError as error:
        raise ConfigError(str(error)) from None
    try:
        config["hyper_bounds"] = plans.effective_bounds(config["hyper_bounds"])
        config["margin"] = gate.margins(config["margin"])
    except (ValueError, TypeError) as error:
        raise ConfigError(str(error)) from None
    for key in ("data", "heldout", "train", "work", "starter", "teacher_dir"):
        if isinstance(config.get(key), str):
            config[key] = os.path.abspath(os.path.join(base, config[key]))
    config["steer"] = {key: os.path.abspath(os.path.join(base, path)) for key, path in config["steer"].items()}
    if config["fetched"] is not None and provision != "fetched":
        raise ConfigError("fetched settings require fetched provisioning")
    if verified:
        if signer or config["starter"] is not None or raw.get("search", False) is not False or config["evaluate_fields"]:
            raise ConfigError("verified provisioning requires installed signing, verified evaluation and local sources")
        config["search"] = False
        if not isinstance(config["nacre"], str) or not config["nacre"]:
            raise ConfigError("verified provisioning requires a checked node binary")
        config["nacre"] = os.path.abspath(os.path.join(base, config["nacre"]))
        try:
            if provision == "fetched":
                config["fetched"] = self_teach.configure_fetched(config, base)
            else:
                config["self_teach"] = self_teach.configure(config["self_teach"], base, config)
        except (ValueError, TypeError, ZeroDivisionError) as error:
            raise ConfigError(str(error)) from None
    elif config["self_teach"] is not None:
        raise ConfigError("self_teach requires teacher provisioning")
    storage = config["limits"].get("storage_bytes")
    if storage is not None and (type(storage) is not int or storage <= 0):
        raise ConfigError("limits.storage_bytes must be a positive integer")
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


def release_point(info):
    value = info.get("release") if isinstance(info, dict) else info
    try:
        raw = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
        if len(raw) != RELEASE_BYTES or raw[:2] != b"\x01\x00":
            return None
        return {"network": int.from_bytes(raw[2:6], "little"), "fork": int.from_bytes(raw[6:10], "little"),
                "block_id": raw[10:42].hex(), "height": int.from_bytes(raw[42:50], "little")}
    except (ValueError, TypeError):
        return None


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
    @property
    def verified(self):
        return self.teacher or self.fetched

    def __init__(self, config, clock=time.time, node=None, search=None, runner=subprocess.run,
                 popen=subprocess.Popen):
        self.config = config
        self.fetched = config["provision"] == "fetched"
        self.teacher = config["provision"] == "teacher"
        self.clock = clock
        self.runner = runner
        self.popen = popen
        self.node = node or nodes.Node(config["nacre"], config["data"], env=config["env"])
        self.work = config["work"]
        self.contributor = os.path.join(config["data"], "contributor")
        os.makedirs(self.work, mode=0o700, exist_ok=True)
        if self.verified and not distill.valid_root(self.work):
            raise ConfigError("verified provisioning requires a private work directory")
        os.makedirs(self.contributor, mode=0o755, exist_ok=True)
        # A network switch keeps these files in place and checks that they
        # are owner-only, and the node reads the source registry only as a
        # private file, so earlier world-readable copies are narrowed.
        for name in ("status.json", "history.jsonl", "sources.json"):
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
        self.denied_operations = set()
        self.since = int(clock() * 1000)
        self.evidence = evidence.Journal(self.contributor, config["env"], config["data"])
        self.producer = (self_teach.Producer(config, self.contributor, self.node, clock, self.is_stopped, runner)
                         if self.verified else None)
        self.dependency_error = self_teach.dependency_reason() if self.verified else None
        self.planner = None
        self.seed_sources()
        if not self.verified:
            self.reconsider_teacher()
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
            saved = self.durable_checkpoint(training) if self.verified and phase == "training" else None
            if phase in ("evaluating", "reinspecting"):
                # The attempt finished; inspect and evaluate it again.
                training["phase"] = "trained"
                self.record("recover", cycle=training["cycle"], resumed="evaluate")
            elif self.verified and phase == "compacting":
                # The journaled compact pass resumes as the same request.
                self.record("recover", cycle=training["cycle"], resumed="compact")
            elif saved:
                # The trained weights were published before the restart.
                training["checkpoint"] = saved
                self.record("recover", cycle=training["cycle"], resumed="checkpoint")
                self.keep_training_result(training, "the daemon restarted after the checkpoint")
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
        try:
            value = store.read_json(os.path.join(self.contributor, "control.json"), None)
        except (OSError, ValueError):
            return {"run": False, "max_memory_gb": None, "steering": "off"}
        control = {"run": True, "max_memory_gb": None, "steering": "auto"}
        if isinstance(value, dict):
            if isinstance(value.get("run"), bool):
                control["run"] = value["run"]
            if gate._float(value.get("max_memory_gb")) and value["max_memory_gb"] > 0:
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

    def is_stopped(self):
        return (not self.control()["run"] or os.path.lexists(os.path.join(self.work, "STOP"))
                or (self.verified and os.path.lexists(os.path.join(self.config["data"], "agent-stop"))))

    def reconsider_teacher(self):
        root = self.config.get("teacher_dir")
        if not root:
            return
        try:
            changed = distill.enter_finished(root, self.contributor, lambda _: None, self.evidence, wait=False)
        except (registry.SourceError, OSError, ValueError):
            return
        if changed:
            self.record("sources-reconsidered", changed=changed, origin="teacher")

    def source_approvals(self, only=None):
        if self.fetched:
            return inputs.fetched_approvals(self.config, self.contributor, only)
        return inputs.teacher_approvals(self.contributor, self.config["teacher_dir"], self.evidence, only=only,
                                        log=self.producer.report_shard if self.producer else None)

    def training_sources(self, approvals=None, *, waiting=None):
        if self.fetched:
            if approvals is None:
                approvals = self.source_approvals()
            return {ident: entry for ident, (entry, _) in approvals.items()}
        if approvals is None:
            approvals = self.source_approvals() if self.config["teacher_dir"] else {}
        waits = self.evidence.teacher_waits({ident: shard for ident, (_, shard) in approvals.items()})
        if waiting is not None:
            waiting.update(waits)
        if self.teacher:
            return {ident: entry for ident, (entry, _) in approvals.items() if ident not in waits}
        approved = registry.approved(registry.load(self.contributor))
        return {ident: entry for ident, entry in approved.items()
                if entry.get("origin") != "teacher" or (ident in approvals and ident not in waits)}

    def require_finished_runs(self, streams):
        waits = self.evidence.teacher_waits({ident: stream["teacher"] for ident, stream in streams.items()
                                             if "teacher" in stream})
        if waits:
            raise TeacherRunWait(next(iter(waits.values())))

    def prepared_sources(self, approved, benchmark=None, approvals=None):
        available = {}
        if approvals is None:
            approvals = self.source_approvals(set(approved))
        for ident, entry in approved.items():
            if not registry.SOURCE_ID.fullmatch(ident) or not entry.get("license"):
                continue
            path = os.path.join(self.config["train"], ident + ".bin")
            if not os.path.isfile(path):
                continue
            try:
                if self.fetched:
                    if benchmark and ident in approvals:
                        available[ident] = inputs.prepared(self.config, ident, approvals[ident], benchmark)
                    continue
                meta = store.read_json(os.path.join(self.config["train"], ident + ".json"), None)
                local_teacher = self.config["teacher_dir"] and os.path.lexists(
                    os.path.join(self.config["teacher_dir"], ident))
                legacy_teacher = entry.get("url") == "local:" + ident and entry.get("license") == "teacher-output"
                if (entry.get("origin") == "teacher" or local_teacher or legacy_teacher
                        or (isinstance(meta, dict) and meta.get("kind") == "teacher")):
                    if ident not in approvals:
                        continue
                    if benchmark is None:
                        if self.verified:
                            benchmark = self.checked_benchmark(self.source_approvals())
                        else:
                            # A manual mixed preparation still needs a bound generation.
                            directory = os.path.dirname(self.config["heldout"])
                            manifest, _ = inputs.checked_file(os.path.join(directory, "manifest.json"), inputs.REF_BYTES)
                            benchmark = {"generation": manifest["sha256"]}
                    available[ident] = inputs.prepared(self.config, ident, approvals[ident], benchmark)
                elif not self.verified:
                    available[ident] = {"path": path, "license": entry["license"]}
                    if entry.get("url"):
                        available[ident]["locator"] = entry["url"]
            except (OSError, ValueError, KeyError, TypeError):
                continue
        return available

    def write_trainer_sources(self, training):
        names = {item["source"] for item in training["plan"]["data"]}
        approved = registry.approved(registry.load(self.contributor))
        approved = {name: approved[name] for name in names if name in approved}
        available = self.prepared_sources(approved, training.get("benchmark"))
        selected = {}
        rebound = training.get("inputs")
        plan = training["plan"]
        for item in plan["data"]:
            ident = item["source"]
            try:
                if ident not in available:
                    raise ValueError("missing approval or prepared shard")
                stream = dict(available[ident])
                if self.fetched or "teacher" in stream:
                    stream["recipe_input"] = inputs.recipe_input_hash(stream["path"], stream["sha256"])
                else:
                    path = stream["path"]
                    stream["sha256"] = inputs.checked_file(path, private=False)[0]["sha256"]
                    index = os.path.splitext(path)[0] + ".idx"
                    if os.path.lexists(index):
                        stream["index_sha256"] = inputs.checked_file(index, private=False)[0]["sha256"]
            except (OSError, ValueError):
                reason = "Source %s needs current approval and a readable, intact stream and index." % ident
                if self.fetched or rebound is not None or training.get("linked"):
                    raise ConfigError(reason) from None
                self.record("source-skipped", source=ident, reason=reason)
                continue
            selected[ident] = stream
        if not selected:
            raise ConfigError("No approved training stream could be pinned.")
        if len(selected) != len(plan["data"]):
            plan["data"] = [row for row in plan["data"] if row["source"] in selected]
            if any("teacher" in stream for stream in selected.values()):
                steering = training.get("steering") or {}
                plan["assist"] = ([{"model": steering["model"], "request_ids": steering["request_ids"]}]
                                  if steering.get("model") else [])
                plan["assist"] = self.with_teacher_assist(plan, selected, steering)
        if rebound is not None and rebound != selected:
            raise ConfigError("the selected training inputs changed")
        if rebound is None:
            self.require_finished_runs(selected)
        training["inputs"] = selected
        path = os.path.join(training["dir"], "sources.json")
        store.write_json(path, self.trainer_snapshot(training, selected))
        return path

    def trainer_snapshot(self, training, selected):
        """Pin the prepared generation and the fields the trainer independently checks."""
        if not self.fetched and not any("teacher" in stream for stream in selected.values()):
            return {"version": 1, "sources": selected}
        benchmark = training.get("benchmark") or {}
        mode = "fetched" if self.fetched else "teacher"
        snapshot = {"version": 1, "mode": mode,
                    "heldout": {"path": self.config["heldout"], "sha256": benchmark["binary"]["sha256"],
                                "index_sha256": benchmark["index"]["sha256"],
                                "manifest_sha256": benchmark["manifest_sha256"],
                                "generation": benchmark["generation"]},
                    "sources": {ident: {"path": stream["path"], "license": stream["license"], "kind": mode,
                                        "revision": stream["revision"], "sha256": stream["sha256"],
                                        "index_sha256": stream["index_sha256"],
                                        "sidecar_sha256": stream["sidecar_sha256"]}
                                for ident, stream in selected.items()}}
        if self.fetched:
            snapshot["fetched_dir"] = self.config["fetched"]["directory"]
        else:
            snapshot["teacher_dir"] = self.config["teacher_dir"]
        steering = training.get("steering")
        if self.fetched and (not steering or training.get("plan_source") not in ("steering", "linked")):
            raise ConfigError("fetched training requires a checked contributor plan")
        if steering:
            snapshot["steering"] = {"model": steering["model"], "request_ids": list(steering["request_ids"])}
        return snapshot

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
        denied = self.denied_operations | {self.state.get("sync_permission")}
        if self.producer:
            denied.add(self.producer.status().get("permission"))
        permission = nodes.permission_reason(denied) if self.status_state != "stopped" else None
        status = {
            "version": 1,
            "state": self.status_state,
            "since": self.since,
            "paused_reason": permission or self.paused_reason,
            "trial": ({"anchor": trial["anchor"], "start": int(trial["start"]), "seal": int(trial["seal"]),
                       "draw_height": int(trial["draw_height"]), "last": int(trial["last"])} if trial else None),
            "plan": ({"method": plan["method"], "regions": plan["regions"], "data": plan["data"],
                      "rationale": None if self.verified else plan["rationale"],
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
        cap_bytes = int(Decimal(str(cap)) * 1_000_000_000)
        return used is not None and used > cap_bytes

    # ---- node ----------------------------------------------------------

    def read_head(self):
        head = self.node.head()
        height = nodes.number(head["height"])
        now = self.clock()
        blocks = self.state.setdefault("blocks", [])
        if not blocks or blocks[-1][1] != height:
            blocks.append([now, height])
            del blocks[:-48]
        self.head = {"height": height, "block_id": head.get("block_id"),
                     "network": head.get("network"), "fork": head.get("fork")}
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
        self.state.pop("sync_permission", None)
        try:
            self.node.sync()
        except nodes.NodeError as error:
            if self.note_permission(error):
                self.state["sync_permission"] = error.operation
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
        if self.is_stopped():
            self.end_process(training)
            self.finish_training(training, "interrupted", "stopped from control.json")
            self.set_state("stopped", "control.json run is false")
            return
        if self.handle_pause(training, self.busy()):
            return
        cap = self.memory_cap()
        planned = ((training.get("plan") or {}).get("budget") or {}).get("memory_gb")
        if training["phase"] == "training" and planned and planned > cap + 1e-9:
            why = "the memory cap was lowered to %.1f GB" % cap
        elif self.over_memory_cap(cap):
            why = "the process group exceeded the memory cap of %.1f GB" % cap
        else:
            return
        self.end_process(training)
        if self.verified and training["phase"] == "training" and self.keep_checkpoint(training, why):
            return
        if self.verified and training["phase"] in ("evaluating", "reinspecting", "compacting", "prebuild",
                                                  "checking", "trained"):
            self.keep_training_result(training, why)
        else:
            self.finish_training(training, "interrupted", why)

    def step(self):
        """Reconcile filing deadlines before dispatching or planning new work."""
        self.denied_operations.clear()
        try:
            self.read_head()
        except nodes.NodeError as error:
            self.supervise()
            self.note_permission(error)
            self.set_state("error", "node unavailable: %s" % error.code)
            if self.producer:
                self.producer.tick(recover_only=True)
            else:
                self.reconsider_teacher()
            self.save()
            self.write_status()
            return
        self.advance_submission()
        if self.producer:
            if not self.dependency_error:
                self.producer.tick(point=self.head)
                self.producer.reconsider()
        else:
            try:
                if registry.take_incoming(self.contributor):
                    self.record("sources-merged")
            except (registry.SourceError, OSError, ValueError):
                self.record("sources-merge-skipped")
            self.reconsider_teacher()
        self.supervise()
        self.maybe_sync()
        try:
            self.advance_training()
        except nodes.NodeError as error:
            if reason := self.note_permission(error):
                self.blocked(reason)
            self.record("node-error", phase="training", code=error.code)
        if (self.state.get("submission") or {}).get("authority_wait") and not self.is_stopped():
            self.blocked(KEY_WAIT)
        self.save()
        self.write_status()

    def running_child(self):
        # A child still needs supervision until its exit has been consumed.
        training = self.state.get("training") or {}
        return training.get("pid") in self.procs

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
                if not self.verified and os.path.exists(os.path.join(self.work, "STOP")):
                    self.stop_training("stop file")
                    self.set_state("stopped", "stop file")
                    self.write_status()
                    break
                self.step()
                time.sleep(self.config["poll_seconds"])
        finally:
            ended.set()
            if self.producer:
                self.producer.close()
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

    def teacher_grant(self):
        return self.training_grant() if self.verified else None

    def training_grant(self):
        try:
            path = os.path.join(self.config["data"], "training")
            policy = json.loads(store.private_read(path, ("policy.json",), 256 << 10))
            grant, = [item for item in policy["grants"] if item.get("principal") == self.config["principal"]
                      and item.get("network") == self.head["network"] and item.get("fork") == self.head["fork"]]
            if self.verified:
                if grant.get("provision", "teacher") != self.config["provision"]:
                    return None
                grant["teacher_build"] = plans.check_methods(grant["teacher_build"], "teacher_build")
                if grant.get("build_payload") is not None or grant.get("bounty") is not None:
                    return None
            elif grant.get("teacher_build") is not None:
                return None
            for key in ("work", "filing", "account"):
                if isinstance(grant[key], list):
                    grant[key] = bytes(grant[key]).hex()
                if not inputs.hash_ok(grant[key]):
                    return None
            if (policy["version"] != 1 or grant["work"] == grant["filing"] or type(grant["expiry"]) is not int
                    or self.head["height"] >= grant["expiry"]
                    or type(grant["requests"]) is not int or grant["requests"] <= 0
                    or type(grant["fees"]) is not int or grant["fees"] < 0
                    or type(grant["device_millis"]) is not int or type(grant["opening_millis"]) is not int
                    or not 0 < grant["opening_millis"] <= grant["device_millis"]
                    or ("period" in grant and grant["period"] is not None
                        and (type(grant["period"]) is not int or grant["period"] <= 0))):
                return None
            return grant
        except (OSError, ValueError, KeyError, TypeError, AttributeError):
            return None

    def live_methods(self, inspection=None):
        allowed = self.config["methods"]
        if self.verified:
            grant = self.teacher_grant()
            if grant is None:
                return []
            allowed = [method for method in allowed if method in grant["teacher_build"]]
        if inspection is not None and type(inspection.get("near_zero")) is not bool:
            # Older trainers implement weight-space as a projection solver.
            allowed = [method for method in allowed if method != "weight-space"]
        return allowed

    def checked_benchmark(self, approved):
        benchmark = inputs.frozen(self.config, approved)
        self.producer.benchmark_binding(benchmark, self.head)
        return benchmark

    def effective_configuration(self):
        scope = {key: self.config[key] for key in ("methods", "method_mix", "hyper_bounds", "caps",
                                                   "margin", "evaluate_seq_len", "evaluate_windows",
                                                   "grow_min_attempts", "self_teach")}
        if self.fetched:
            scope["fetched"] = self.config["fetched"]
        scope["live_memory_gb"] = self.memory_cap()
        return evidence.sha(json.dumps(scope, sort_keys=True).encode())

    def blocked(self, reason):
        self.set_state("waiting", reason)
        if self.state.get("blocker") != reason:
            self.state["blocker"] = reason
            self.record("waiting", reason=reason)

    def note_permission(self, error):
        if error.code != "permission-denied" or error.operation not in nodes.STANDING_OPERATIONS:
            return None
        missing = {error.operation}
        if error.operation == "work/edit-capacity":
            # Capacity admission checks the entire standing scope at once.
            # The CLI names the requested read even when a different row is missing.
            scope = self.standing_scope()
            if scope is not None:
                missing = nodes.STANDING_OPERATIONS - scope
                if not missing:
                    return "The node refused work/edit-capacity. Check the service's training grant and its work and filing IDs."
        self.denied_operations.update(missing)
        return nodes.permission_reason(missing)

    def standing_scope(self):
        env = self.config["env"]
        home = (os.environ if env is None else env).get("HOME")
        if not home or not self.head:
            return None
        try:
            raw = store.private_read(os.path.join(home, ".nacre"), ("grants.json",), 256 << 10)
            policy = store.decode_json(raw)
            scope, = [grant["operations"] for grant in policy["grants"] if grant.get("client") == "cli"
                      and grant.get("principal") == self.config["principal"]
                      and grant.get("network") == self.head["network"] and grant.get("fork") == self.head["fork"]]
            if policy["version"] == 1 and isinstance(scope, list) and all(isinstance(op, str) for op in scope):
                return set(scope)
        except (OSError, ValueError, KeyError, TypeError, AttributeError):
            pass

    def training_storage_used(self):
        if self.producer:
            return self.producer.storage_used()
        total = 0
        for root in (self.work, self.config["train"]):
            for directory, _, files in os.walk(root, followlinks=False):
                for name in files:
                    try:
                        total += os.lstat(os.path.join(directory, name)).st_size
                    except FileNotFoundError:
                        continue
        return total

    def start_cycle(self, control):
        cycle = self.state["cycle"]
        submission = self.state.get("submission")
        if submission and (self.verified or
                           self.node_signs() and submission["phase"] in ("build", "building", "prepare")):
            return
        if self.authority_waiting(self.state.get("capacity_wait", {})):
            return
        if not self.live_methods():
            self.blocked("the checked training grant allows no configured method")
            return
        approvals = self.source_approvals() if self.verified else None
        waiting = {}
        approved = self.training_sources(approvals, waiting=waiting)
        if not approved:
            reason = "no approved data source"
            if self.verified:
                reason = "waiting for verified %s source approvals" % self.config["provision"]
            if self.producer:
                reason = self.producer.status().get("reason") or reason
            self.blocked(next(iter(waiting.values()), reason))
            return
        benchmark = None
        if self.fetched and control["steering"] == "off":
            self.blocked("fetched training requires contributor steering")
            return
        if self.verified:
            try:
                benchmark = self.checked_benchmark(approvals)
            except nodes.NodeError as error:
                self.blocked(self.note_permission(error) or self.producer.status().get("reason") or str(error))
                return
            except (OSError, ValueError, KeyError, TypeError):
                self.blocked(self.producer.status().get("reason") or "waiting for an intact frozen held-out set")
                return
        prepared = self.prepared_sources(approved, benchmark, approvals)
        if not prepared:
            self.blocked(next(iter(waiting.values()), "no approved data source has a prepared training shard"))
            return
        info = self.node.model()
        if not nodes.same_point(release_point(info), self.head):
            self.blocked("model info is not bound to the checked point")
            return
        digest = model_identity(info)
        signature = None
        if self.verified:
            signature = evidence.sha(json.dumps({
                "model": digest, "benchmark": benchmark, "sources": prepared, "methods": self.live_methods(),
                "grant": self.teacher_grant(), "bounds": self.config["hyper_bounds"],
                "caps": {**self.config["caps"], "memory_gb": self.memory_cap()}, "margin": self.config["margin"],
            }, sort_keys=True).encode())
            retry = self.state.get("retry")
            if retry and retry["binding"] == signature and self.clock() < retry.get("next_at", 0):
                self.blocked("waiting before retrying the current parent and inputs")
                return
            if retry and retry["binding"] != signature:
                self.state.pop("retry", None)
            try:
                self.work_approval()
            except (ConfigError, nodes.NodeError, ValueError, TypeError, KeyError) as error:
                reason = self.note_permission(error) if isinstance(error, nodes.NodeError) else None
                self.blocked(reason or "waiting for the checked work allowance")
                return
        self.state["cycle"] += 1
        directory = os.path.join(self.work, "attempts", "%06d" % cycle)
        os.makedirs(directory, mode=0o700, exist_ok=True)
        training = {"cycle": cycle, "phase": "inspecting", "dir": directory, "model": digest,
                    "point": self.head.copy(), "started": self.clock(), "pid": None, "paused": False,
                    "paused_seconds": 0.0, "benchmark": benchmark, "retry_binding": signature,
                    "configuration": self.effective_configuration() if self.verified else None}
        linked = self.state.pop("linked", None) if self.verified else None
        if linked:
            # The one linked strict run of a plan whose live recheck failed:
            # taken with the cycle, so it runs at most once across restarts.
            training["linked"] = linked
        self.state["training"] = training
        args = ["inspect", "--node", self.config["data"]]
        try:
            args.extend(nodes.capacity_inspect_args(self, training, info))
            self.state.pop("capacity_wait", None)
        except (OSError, ValueError, nodes.NodeError) as error:
            if isinstance(error, nodes.NodeError) and error.code == "human-action-required":
                # Capacity checks the installed signer before any attempt.
                # Preserve the cycle and any pending linked run.
                self.state.update(training=None, cycle=cycle)
                if linked:
                    self.state["linked"] = linked
                self.defer_for_key(self.state.setdefault("capacity_wait", {}))
                return
            moved = isinstance(error, nodes.NodeError) and error.code == "wrong-branch"
            permission = self.note_permission(error) if isinstance(error, nodes.NodeError) else None
            reason = permission or str(error)
            self.blocked(reason)
            self.finish_training(training, "stale-base" if moved else "refused", reason)
            return
        if self.verified:
            self.launch(training, args, "inspect")
            return
        inspection = self.trainer_json(args, directory, "inspect")
        self.finish_inspection(training, inspection, {ident: approved[ident] for ident in prepared}, control)

    def finish_inspection(self, training, inspection, approved, control):
        if not isinstance(inspection, dict) or inspection.get("ok") is not True:
            reason = self.trainer_permission(training, "inspect") or "the checked model inspection is unavailable"
            self.blocked(reason)
            self.finish_training(training, "refused", reason)
            return
        try:
            nodes.checked_inspection(self, training, inspection)
        except (OSError, KeyError, TypeError, ValueError, nodes.NodeError) as error:
            moved = isinstance(error, nodes.NodeError) and error.code == "wrong-branch"
            permission = self.note_permission(error) if isinstance(error, nodes.NodeError) else None
            reason = permission or "the inspection binding could not be verified"
            self.blocked(reason)
            self.finish_training(training, "stale-base" if moved else "refused", reason)
            return
        methods = self.live_methods(inspection)
        if self.verified:
            source = dict(inspection.get("source") or {})
            binding = source.get("binding") if isinstance(source.get("binding"), dict) else {}
            for key in ("rules", "manifest"):
                source.setdefault(key, binding.get(key))
            point = source.get("head") or {}
            if (not nodes.same_point(point, training["point"]) or not inputs.hash_ok(source.get("rules"))
                    or not inputs.hash_ok(source.get("manifest")) or type(inspection.get("zero_model")) is not bool
                    or not plans.model_size(inspection) or not plans.region_names(inspection)):
                self.finish_training(training, "refused", "the checked model inspection lacks a current binding")
                return
            training["parent"] = {key: source[key] for key in ("rules", "manifest")}
            inspection = {**inspection, "source": source}
        export = inspection["source"].get("export")
        if export is not None:
            try:
                training["export"] = inputs.export_stamp(export)
            except (OSError, ValueError, TypeError, KeyError):
                self.finish_training(training, "refused", "the checked model export is incomplete or linked")
                return
        grow_blocked = plans.grow_block_reason(self.planning_history(), inspection, self.config["grow_min_attempts"])
        if "weight-space" in methods and not all(type(inspection.get("weight_space_memory", {}).get(key)) is int
                                               for key in plans.WEIGHT_SPACE_MEMORY_FIELDS):
            methods = [method for method in methods if method != "weight-space"]
        mix = plans.mix_view(self.planning_history(), methods, self.config["method_mix"],
                             grow_blocked=bool(grow_blocked))
        training.update(model_size=plans.model_size(inspection), method_mix=mix, inspection=True,
                        eligible=methods, grow_blocked=grow_blocked)
        training["methods"] = self.round_methods(training, grow_blocked)
        if not training["methods"]:
            reason = ("the installed trainer does not report analytic weight-space capability"
                      if "weight-space" in self.live_methods() and "weight-space" not in methods
                      else grow_blocked if "grow" in methods else None)
            self.finish_training(training, "refused", reason or "no eligible training method")
            return
        caps = self.config["caps"]
        reserve = self.config["evaluate_reserve_seconds"]
        steering = control["steering"] != "off" and bool(approved)
        if self.teacher and steering:
            binding = training["retry_binding"]
            history = self.state.get("steering_offers")
            if not history or history["binding"] != binding:
                history = self.state["steering_offers"] = {"binding": binding, "offers": []}
            choices = [control["steering"], training["methods"]]
            if choices in history["offers"]:
                steering = False
            else:
                history["offers"].append(choices)
                del history["offers"][:-16]
        wait = self.config["plan_wait_seconds"] if steering else 0
        target, window = self.schedule(wait + caps["seconds"] + reserve)
        try:
            deadlines = self.node.trials()
        except nodes.NodeError as error:
            if reason := self.note_permission(error):
                self.blocked(reason)
                self.finish_training(training, "refused", reason)
                return
            deadlines = []
        training.update(phase="planning", target_start=target, window=window, layout=nodes.offsets(deadlines))
        zero = inspection.get("zero_model") is True
        if steering and training.get("linked"):
            self.record("steering-skipped", cycle=training["cycle"], reason="a linked run reuses its original plan")
            training.update(request=None, plan_deadline=self.clock())
        elif steering and (self.verified or not zero):
            request = self.steer_request(training["cycle"], inspection, approved, target, window,
                                         control, training["methods"], mix, grow_blocked)
            training.update(request=request, plan_deadline=self.clock() + wait)
        else:
            if steering and zero:
                self.record("steering-skipped", cycle=training["cycle"], reason="using the built-in zero-parent plan")
            training.update(request=None, plan_deadline=self.clock())
        store.write_json(os.path.join(training["dir"], "inspection.json"), inspection)
        self.state.pop("blocker", None)
        self.record("cycle", cycle=training["cycle"], target_start=target, window=store.iso(window),
                    block_seconds=round(self.block_seconds(), 1), steering=control["steering"],
                    methods=training["methods"], grow_blocked=grow_blocked)

    def round_methods(self, training, grow_blocked=None, *, skip=()):
        """Apply live method authority, then the mix and this pass's failures."""
        allowed = self.live_methods()
        allowed = [method for method in allowed if method in training.get("eligible", allowed)]
        retry = self.state.get("retry") if self.verified else None
        tried = retry.get("tried", []) if retry and retry["binding"] == training.get("retry_binding") else []
        mix = training.get("method_mix")
        due = mix.get("due") if mix else training.get("methods") if "method_mix" not in training else None
        chosen = plans.round_methods(allowed, {"due": due}, grow_blocked=bool(grow_blocked))
        usable = [method for method in chosen if method not in tried and method not in skip]
        eligible = plans.round_methods(allowed, None, grow_blocked=bool(grow_blocked))
        return usable or [method for method in eligible if method not in tried and method not in skip]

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
            "search_allowed": self.search is not None,
            "search_results": self.state.get("search_results") or [],
        }
        store.write_json(os.path.join(self.config["steer"]["outbox"], "request-%s.json" % ident), request)
        if self.producer:
            self.start_steering(request)
        return ident

    def start_steering(self, request):
        if self.planner and self.planner.is_alive():
            return
        outbox = self.config["steer"]["outbox"]
        marker = os.path.join(outbox, "answering-%s.json" % request["id"])
        target = os.path.join(self.config["steer"]["inbox"], "plan-%s.json" % request["id"])

        def answer():
            try:
                store.write_json(marker, {"deadline": request["deadline"]})
                reply = self.producer.steering(request)
                if self.clock() < request["deadline"] / 1000:
                    store.write_json(target, reply or {"request": request["id"]})
            except (OSError, ValueError, RuntimeError, TypeError):
                if self.clock() < request["deadline"] / 1000:
                    store.write_json(target, {"request": request["id"]})
            finally:
                try:
                    os.unlink(marker)
                except FileNotFoundError:
                    pass

        self.planner = threading.Thread(target=answer, name="teacher-planner", daemon=True)
        self.planner.start()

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

    def take_linked_plan(self, training):
        """Validate the original plan of a linked run anew at the latest parent.

        The plan, inputs, seed, settings and verified assistance stay; the
        layout, method eligibility, rights and budgets are checked again.
        A plan that no longer fits finishes with its reason."""
        linked = training["linked"]
        steering = linked.get("steering") or {}
        waiting = {}
        approved = self.training_sources(waiting=waiting)
        for row in linked["plan"]["data"]:
            if row["source"] in waiting:
                self.blocked(waiting[row["source"]])
                return False
        available = self.prepared_sources(approved, training.get("benchmark"))
        approved = {ident: approved[ident] for ident in available}
        inspection = store.read_json(os.path.join(training["dir"], "inspection.json"), {})
        training["model_size"] = plans.model_size(inspection)
        caps = self.attempt_caps(training)
        bounds = self.config["hyper_bounds"]
        original = dict(linked["plan"])
        original["budget"] = {**original["budget"], "seconds": min(original["budget"]["seconds"], caps["seconds"]),
                              "steps": min(original["budget"]["steps"], caps["steps"])}
        # The teacher records are merged in again from the verified inputs.
        original.pop("assist", None)
        if steering.get("model"):
            original["assist"] = [{"model": steering["model"], "request_ids": list(steering.get("request_ids") or [])}]
        try:
            if original["method"] not in training.get("methods", ()):
                raise plans.PlanError("the linked method is no longer eligible")
            chosen = plans.validate(original, sources=approved, caps=caps, inspection=inspection,
                                    bounds=bounds, assist_models=(steering.get("model"),) if steering.get("model") else (),
                                    methods=training["methods"], grow_blocked=training.get("grow_blocked"),
                                    zero_model=inspection.get("zero_model") is True)
            if chosen["method"] == "grow":
                chosen = self.fit_growth(training, chosen, "linked")
            if chosen["method"] in ("gradient", "grow"):
                chosen["budget"]["memory_gb"] = self.memory_cap()
            chosen, _ = plans.fit_weight_space(chosen, inspection, bounds)
            chosen["assist"] = self.with_teacher_assist(chosen, available, steering, inspection)
        except (plans.PlanError, KeyError, TypeError, ValueError) as error:
            self.finish_training(training, "refused", "the linked plan no longer fits: %s" % str(error)[:200])
            return False
        training.update(plan=chosen, plan_source=linked.get("plan_source") or "default", steering=steering)
        if linked.get("mix_method"):
            training["mix_method"] = linked["mix_method"]
        store.write_json(os.path.join(training["dir"], "plan.json"), chosen)
        self.record("plan", cycle=training["cycle"], source="linked", linked_from=linked["origin_cycle"],
                    method=chosen["method"], sources=[item["source"] for item in chosen["data"]], plan=chosen)
        return True

    def take_plan(self, training):
        """Validate a current reply or make a fresh, independent local plan."""
        if self.verified and training.get("linked"):
            return self.take_linked_plan(training)
        request = training.get("request")
        offer, reply = None, None
        if request:
            inbox = os.path.join(self.config["steer"]["inbox"], "plan-%s.json" % request)
            outbox = os.path.join(self.config["steer"]["outbox"], "request-%s.json" % request)
            steering_off = self.control()["steering"] == "off"
            arrived = training.get("reply_seen")
            if arrived is None and os.path.exists(inbox):
                arrived = training["reply_seen"] = self.clock()
            if arrived is None and not steering_off and self.clock() < training["plan_deadline"]:
                return False
            if arrived is not None and not steering_off and arrived < training["plan_deadline"]:
                try:
                    reply = store.read_json(inbox, None)
                    offer = store.read_json(outbox, None)
                except (ValueError, OSError):
                    self.record("plan-refused", cycle=training["cycle"], reason="invalid steering envelope")
            elif arrived is not None:
                self.record("plan-refused", cycle=training["cycle"],
                            reason="steering is off" if steering_off else "the reply came after the deadline")
            for path in (inbox, outbox):
                try:
                    os.replace(path, os.path.join(training["dir"], os.path.basename(path)))
                except FileNotFoundError:
                    pass
        waiting = {}
        approved = self.training_sources(waiting=waiting)
        available = self.prepared_sources(approved, training.get("benchmark"))
        approved = {ident: approved[ident] for ident in available}
        if not available:
            if waiting:
                self.blocked(next(iter(waiting.values())))
                return False
            self.finish_training(training, "refused", "no approved data source has a prepared training shard")
            return False
        inspection = store.read_json(os.path.join(training["dir"], "inspection.json"), {})
        training["model_size"] = plans.model_size(inspection)
        history = self.planning_history()
        grow_blocked = plans.grow_block_reason(history, inspection, self.config["grow_min_attempts"])
        caps = self.attempt_caps(training)
        zero = inspection.get("zero_model") is True
        bounds = self.config["hyper_bounds"]
        skipped = set()
        chosen = None
        source = "default"
        steering = {}
        methods = self.round_methods(training, grow_blocked)
        gradient_turn = training.get("gradient_turn", self.state.get("gradient_turn", 0))
        if isinstance(reply, dict) and reply.get("request") == request:
            try:
                methods_at_prompt = training["methods"]
                if self.verified:
                    chosen, steering = self.checked_steering(reply, offer)
                    arrived_ms = int(arrived * 1000)
                    if not offer["created"] <= arrived_ms < offer["deadline"]:
                        raise plans.PlanError("the steering reply was outside the saved request window")
                    steering.update(request=offer, arrived_ms=arrived_ms)
                else:
                    self.take_search(reply)
                    steering = reply.get("steering") or {}
                    chosen = reply.get("plan")
                    model = steering.get("model")
                    choice = self.control()["steering"]
                    if choice not in plans.STEERING_WORDS and model != choice:
                        raise plans.PlanError("the plan came from a model the steering choice does not name")
                chosen = plans.validate(chosen, sources=approved, caps=caps, inspection=inspection, bounds=bounds,
                                        assist_models=(steering.get("model"),) if steering.get("model") else (),
                                        methods=[method for method in methods if method in methods_at_prompt],
                                        grow_blocked=grow_blocked, zero_model=zero)
                if chosen["assist"] and chosen["assist"] != [{"model": steering.get("model"),
                                                              "request_ids": steering.get("request_ids")}]:
                    raise plans.PlanError("the steering provenance does not match the answer")
                source = "steering"
            except (plans.PlanError, TypeError, KeyError, AttributeError) as error:
                self.record("plan-refused", cycle=training["cycle"], reason=str(error)[:300])
                chosen, steering = None, {}
        while methods:
            if self.fetched and chosen is None:
                self.finish_training(training, "refused", "fetched training requires a checked contributor plan")
                return False
            if chosen is None:
                proposed = plans.bounded_default(
                    plans.default_plan(training["cycle"], history, {}, inspection, caps, methods,
                                       grow_min_attempts=self.config["grow_min_attempts"],
                                       gradient_turn=gradient_turn), bounds)
                method = proposed["method"]
                local = available
                if method == "weight-space" and any("teacher" in value for value in local.values()):
                    length = proposed["hyper"]["seq_len"]
                    _, low, high = bounds[method].get("seq_len", plans.HYPER_BOUNDS[method]["seq_len"])
                    usable = {key: value for key, value in available.items() if "teacher" not in value or (
                        value["train_pairs"] >= low and value["validation_pairs"] >= 1)}
                    if usable:
                        longest = max(value.get("train_pairs", high) for value in usable.values())
                        length = min(high, max(low, min(length, longest)))
                    local = {key: value for key, value in usable.items() if value.get("train_pairs", length) >= length}
                    proposed["hyper"]["seq_len"] = length
                candidates = self.default_sources(approved, training, local)
                if not candidates:
                    self.record("method-skipped", cycle=training["cycle"], method=method,
                                reason="no compatible source has enough verified pairs for the requested windows")
                    skipped.add(method)
                    methods = self.round_methods(training, grow_blocked, skip=skipped)
                    continue
                proposed["data"] = [{"source": ident, "weight": entry.get("default_weight", 1.0)}
                                    for ident, entry in candidates.items()]
                groups = plans.gradient_region_groups(inspection) if method == "gradient" else []
                if len(groups) > 1:
                    proposed["regions"] = self.checked_gradient_regions(training, inspection, groups, gradient_turn)
                    if proposed["regions"] is None:
                        return False
                try:
                    chosen = plans.validate(proposed, sources=approved, caps=caps, inspection=inspection,
                                            bounds=bounds, methods=methods, zero_model=zero)
                except plans.PlanError as error:
                    self.record("plan-refused", cycle=training["cycle"], reason="default plan: %s" % error)
                    self.finish_training(training, "refused", "the default plan was refused: %s" % str(error)[:300])
                    return False
            method = chosen["method"]
            try:
                if method == "grow":
                    chosen = self.fit_growth(training, chosen, source)
                if method in ("gradient", "grow"):
                    # Gradient's batch-halving path uses the full live memory cap.
                    chosen["budget"]["memory_gb"] = self.memory_cap()
                chosen, changes = plans.fit_weight_space(chosen, inspection, bounds)
                if method == "weight-space":
                    effective = {**plans.EFFECTIVE_DEFAULTS[method], **chosen["hyper"]}
                    if len(effective["scales"]) > chosen["budget"]["steps"]:
                        raise plans.WeightSpaceBudgetError("the step allowance cannot compare every analytic scale")
                    if any((self.fetched or "teacher" in available[item["source"]]) and (
                            available[item["source"]]["train_pairs"] < effective["seq_len"]
                            or available[item["source"]]["validation_pairs"] < 1) for item in chosen["data"]):
                        raise plans.WeightSpaceBudgetError("an analytic source has too few separate training or validation pairs")
                chosen["assist"] = self.with_teacher_assist(chosen, available, steering, inspection)
                if changes:
                    self.record("plan-shrunk", cycle=training["cycle"], method=method, changes=changes,
                                memory_gb=chosen["budget"]["memory_gb"])
                break
            except plans.PlanError as error:
                self.record("method-skipped" if source == "default" else "plan-refused",
                            cycle=training["cycle"], method=method, reason=str(error)[:300])
                if source == "default":
                    skipped.add(method)
                    if method == "grow":
                        grow_blocked = str(error)
                    methods = self.round_methods(training, grow_blocked, skip=skipped)
                chosen, source, steering = None, "default", {}
        if chosen is None:
            self.finish_training(training, "out-of-budget", "No other eligible method has a feasible plan")
            return False
        training["plan"] = chosen
        mix = training.get("method_mix")
        due = mix.get("due") if mix else None
        if grow_blocked and due and "grow" in due and "gradient" not in due and chosen["method"] == "gradient":
            training["mix_method"] = "grow"
        elif due and chosen["method"] not in due:
            self.record("method-share-unmet", cycle=training["cycle"], due=due)
        training["plan_source"] = source
        training["steering"] = steering
        store.write_json(os.path.join(training["dir"], "plan.json"), chosen)
        if source == "default" and chosen["method"] == "gradient" and "gradient_turn" not in training:
            training["gradient_turn"] = gradient_turn
            self.state["gradient_turn"] = gradient_turn + 1
        self.record("plan", cycle=training["cycle"], source=source, method=chosen["method"],
                    sources=[item["source"] for item in chosen["data"]], plan=chosen,
                    **({"growth": chosen["growth"]} if "growth" in chosen else {}))
        return True

    def checked_gradient_regions(self, training, inspection, groups, turn):
        """Choose a whole default gradient path against the current checked activity."""
        point = training["point"]
        if not nodes.same_point(self.head, point):
            self.finish_training(training, "stale-base", "the checked point changed before training")
            return None
        height = nodes.number(point["height"])
        after = max(0, height - 18)
        parent = training.get("parent") or {}
        binding = {"rules": parent["rules"], "model": parent["manifest"]} if parent else {}
        try:
            items = self.node.edit_activity(after)
            activity = filing.activity_accesses(items, point, after, binding)
            if not nodes.same_point(self.node.head(), point):
                raise nodes.NodeError("stale-reference", "the checked point changed during edit activity")
            group, conflicts = filing.rank_gradient_groups(groups, inspection, activity, turn)
        except (nodes.NodeError, plans.PlanError) as error:
            self.blocked("waiting for checked gradient edit activity: %s" % error)
            return None
        if conflicts and height <= self.state.setdefault("gradient_conflict_height", height):
            self.blocked("waiting for the next checked block before choosing a contested gradient plan")
            return None
        return group

    def checked_steering(self, reply, offer):
        if not isinstance(offer, dict) or set(reply) - {"request", "plan", "search", "propose", "steering"}:
            raise plans.PlanError("missing checked steering offer")
        record = reply["steering"]
        model, ids, refs = record["model"], record["request_ids"], record["evidence"]
        if (not plans.model_id_ok(model) or not isinstance(ids, list) or not isinstance(refs, list)
                or len(set(ids)) != len(ids) or not 1 <= len(ids) == len(refs) <= 2):
            raise plans.PlanError("invalid checked steering evidence")
        runs = {}
        job, content = None, None
        try:
            choice = self.control()["steering"]
            selection = chat.Client(self.config["nacre"], self.config["data"], self.work, env=self.config["env"],
                                    timeout=self.config["poll_seconds"]).selection()
            if choice == "off" or model not in selection.planners or (choice != "auto" and choice != model):
                raise plans.PlanError("the steering role is no longer available")
            settings = self.producer.steering_config()
            instructions = steer.read_instructions(settings["instructions"]) if settings.get("instructions") else None
            expected = [{"role": "system", "content": steer.system_prompt(instructions)},
                        {"role": "user", "content": steer.prompt(offer)}]
            for step, (rid, ref) in enumerate(zip(ids, refs)):
                job, matched = self.evidence.verify(ref, "contributor", model, runs)
                if (matched["request_id"] != rid or job["step"] != step
                        or job["run"] != chat.run_id("steer", offer["id"], model)
                        or job["chat"]["messages"] != expected
                        or job["chat"].get("max_tokens") != settings.get("max_tokens")
                        or job["chat"].get("reasoning_effort") != settings.get("reasoning_effort")):
                    raise plans.PlanError("the steering request does not match its saved offer")
                content = matched["content"]
                if step + 1 < len(ids):
                    try:
                        steer.check_envelope(steer.extract_json(content), offer)
                    except (ValueError, plans.PlanError) as error:
                        expected = steer.repair_messages(expected, content, error)
                    else:
                        raise plans.PlanError("a checked steering answer did not need repair")
            chosen, _, _ = steer.check_envelope(steer.extract_json(content), offer)
        except (chat.AccessError, ValueError, OSError, KeyError, TypeError, IndexError):
            raise plans.PlanError("steering evidence could not be matched to the node") from None
        chosen["assist"] = [{"model": model, "request_ids": ids}]
        if chosen != reply["plan"]:
            raise plans.PlanError("the steering plan differs from the checked answer")
        return chosen, {**record, "positions": {rid: [job["run"], i] for i, rid in enumerate(ids)}}

    def default_sources(self, approved, training, available):
        """Rotate whole inputs and retain the compatible prefix in that order."""
        names = sorted(available)
        if not names:
            return {}
        turn = training["cycle"] % len(names)
        names = names[turn:] + names[:turn]
        kept = {}
        for ident in names:
            if len(kept) >= plans.MAX_SOURCES:
                break
            if kept and bool(available[ident].get("teacher")) != bool(available[next(iter(kept))].get("teacher")):
                continue
            trial = [*kept, ident]
            try:
                self.with_teacher_assist({"data": [{"source": item} for item in trial], "assist": []}, available)
            except plans.PlanError:
                continue
            kept[ident] = approved[ident]
        return kept

    def with_teacher_assist(self, chosen, available=None, steering=None, inspection=None):
        """Keep verified dependencies in run order, with steering after data."""
        if available is None:
            available = {item["source"]: {"teacher": teacher_record(self.config, item["source"])}
                         for item in chosen["data"]}
        streams = [available[item["source"]] for item in chosen["data"]]
        records = [item["teacher"] for item in streams if item.get("teacher")]
        if records and len(records) != len(streams):
            raise plans.PlanError("the selected streams have incompatible origins")
        if chosen["assist"]:
            records.extend({**record, "positions": (steering or {}).get("positions", {})} for record in chosen["assist"])
        models = {record["model"] for record in records}
        if len(models) > 1:
            raise plans.PlanError("the recipe can record only one model across steering and data sources")
        ids, seen, by_run = [], {}, {}
        for record in records:
            for rid in record["request_ids"]:
                binding = record.get("positions", {}).get(rid)
                if rid in seen:
                    if binding is None or seen[rid] != binding:
                        raise plans.PlanError("a provider request ID names conflicting evidence")
                    continue
                seen[rid] = binding
                if binding is None:
                    by_run[None, rid] = [(0, rid)]
                else:
                    by_run.setdefault((binding[0],), []).append((binding[1], rid))
        for steps in by_run.values():
            if len({step for step, _ in steps}) != len(steps):
                raise plans.PlanError("different request IDs occupy one node step")
            ids.extend(rid for _, rid in sorted(steps))
        assist = [{"model": next(iter(models)), "request_ids": ids}] if models else []
        if all("license" in item for item in streams):
            method = chosen.get("method")
            settings = None
            if method == "weight-space":
                hyper = {**plans.EFFECTIVE_DEFAULTS[method], **chosen["hyper"]}
                settings = 2 + 1 + 32 + 16 + 8 + 1 + 8 * len(hyper["scales"]) + 4
                settings += 1 + 4 * hyper["rank"] + 1 + 40 * len(streams)
            inputs.recipe_bound(assist, streams, settings_bytes=settings,
                                limits=(inspection or {}).get("recipe_limits"))
        if len(ids) > plans.MAX_REQUEST_IDS:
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

    def evaluation_budget(self):
        return {"seconds": int(self.config["evaluate_reserve_seconds"]), "memory_gb": self.memory_cap()}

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

    def trainer_permission(self, training, step):
        try:
            path = os.path.join(training["dir"], "%s.err" % step)
            with open(path, "rb") as handle:
                handle.seek(max(0, os.fstat(handle.fileno()).st_size - 4096))
                lines = handle.read(4096).splitlines()
            reply = json.loads(lines[-1])
            operation = reply.get("operation")
            if isinstance(operation, str):
                return self.note_permission(nodes.NodeError(reply.get("node_code"), "", operation=operation))
        except (OSError, IndexError, ValueError, AttributeError):
            pass

    def launch(self, training, args, name):
        directory = training["dir"]
        out = open(os.path.join(directory, "%s.out" % name), "wb")
        err = open(os.path.join(directory, "%s.err" % name), "wb")
        try:
            options = {"umask": 0o077} if self.verified else {}
            proc = self.popen(self.trainer_command(args), stdout=out, stderr=err, **options,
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
        if training:
            if training.get("pid"):
                self.end_process(training)
            if self.verified and training.get("phase") in ("trained", "prebuild", "reinspecting", "compacting",
                                                          "evaluating", "checking", "kept"):
                # A completed attempt outlives a service stop: its saved jobs
                # are reconciled at startup and only an evaluation or the live
                # inspection reruns; a journaled compact pass resumes.
                if training["phase"] in ("evaluating", "reinspecting"):
                    training["phase"] = "trained"
                training["paused"] = False
                training.pop("paused_at", None)
                self.record("suspend", cycle=training["cycle"], phase=training["phase"], why=why)
                self.save()
                return
            self.finish_training(training, "interrupted", why)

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
                self.set_state("waiting", "the inference service is busy")
                self.finish_training(training, "interrupted", "the inference service is busy")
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
        if self.is_stopped():
            if training:
                if training.get("pid"):
                    self.end_process(training)
                self.finish_training(training, "interrupted", "stopped from control.json")
            self.set_state("stopped", "control.json run is false")
            return
        if self.dependency_error and training is None and not self.state.get("submission"):
            self.blocked(self.dependency_error)
            return
        busy = self.busy()
        if training is None:
            if busy:
                self.set_state("waiting", "the inference service is busy")
                return
            self.start_cycle(control)
            training = self.state.get("training")
            if training is None:
                return
        if training.get("pid") and self.handle_pause(training, busy):
            return
        if training.get("paused"):
            self.set_state("waiting", "the inference service is busy")
            return
        phase = training["phase"]
        if phase == "inspecting":
            code = self.poll(training)
            if code is None:
                if self.running_seconds(training) > self.config["caps"]["seconds"]:
                    self.end_process(training)
                    self.finish_training(training, "out-of-budget", "model inspection timed out")
                return
            self.procs.pop(training["pid"], None)
            training["pid"] = None
            try:
                inspection = store.read_json(os.path.join(training["dir"], "inspect.out"), None) if code == 0 else None
            except (OSError, ValueError):
                inspection = None
            self.cut_outputs(training, "inspect")
            if not nodes.same_point(self.head, training["point"]):
                self.finish_training(training, "stale-base", "the checked point changed during inspection")
                return
            approved = self.training_sources()
            if self.fetched:
                prepared = self.prepared_sources(approved, training["benchmark"])
                approved = {name: approved[name] for name in prepared}
            self.finish_inspection(training, inspection, approved, control)
            if not self.state["training"]:
                return
            phase = training["phase"]
        if phase == "planning":
            self.set_state("training")
            if busy:
                self.set_state("waiting", "the inference service is busy")
                return
            if not self.take_plan(training):
                return
            if training["plan"]["method"] not in self.live_methods():
                # Checked once more right before any trainer process starts.
                self.finish_training(training, "refused", "method %s is not allowed on this machine"
                                     % training["plan"]["method"])
                return
            if self.attempt_caps(training)["seconds"] < self.config["min_attempt_seconds"]:
                self.finish_training(training, "out-of-budget", "too little time before the window")
                return
            if not nodes.same_point(self.head, training["point"]):
                self.finish_training(training, "stale-base", "the checked point changed before training")
                return
            try:
                nodes.capacity_at(self, training, training["point"])
            except (OSError, KeyError, TypeError, ValueError, nodes.NodeError):
                self.finish_training(training, "refused", "the saved capacity or training grant changed before training")
                return
            if self.verified:
                try:
                    if self.checked_benchmark(self.source_approvals()) != training["benchmark"]:
                        raise ValueError("the frozen benchmark changed")
                except (OSError, KeyError, ValueError, TypeError, nodes.NodeError) as error:
                    reason = self.note_permission(error) if isinstance(error, nodes.NodeError) else None
                    self.set_state("waiting", reason or "the current exam inventory has not checked the training benchmark")
                    return
            plan = dict(training["plan"])
            if training.get("plan_source") == "default" and plan["method"] == "gradient" and not training.get("linked"):
                inspection = store.read_json(os.path.join(training["dir"], "inspection.json"), {})
                groups = plans.gradient_region_groups(inspection)
                if len(groups) > 1:
                    regions = self.checked_gradient_regions(training, inspection, groups, training["gradient_turn"])
                    if regions is None:
                        return
                    if regions != plan["regions"]:
                        plan["regions"] = regions
                        self.record("plan-refreshed", cycle=training["cycle"], regions=regions)
                    self.state.pop("gradient_conflict_height", None)
            caps = self.attempt_caps(training)
            if caps["seconds"] < self.config["min_attempt_seconds"]:
                self.finish_training(training, "out-of-budget", "too little time before the window")
                return
            plan["budget"] = {**plan["budget"],
                              "seconds": min(plan["budget"]["seconds"], caps["seconds"]),
                              "steps": min(plan["budget"]["steps"], caps["steps"])}
            training["plan"] = plan
            try:
                sources = self.write_trainer_sources(training)
            except TeacherRunWait as wait:
                self.blocked(str(wait))
                return
            except (ConfigError, plans.PlanError) as error:
                self.blocked(str(error))
                self.finish_training(training, "refused", str(error))
                return
            training["phase"] = "training"
            store.write_json(os.path.join(training["dir"], "plan.json"), plan)
            args = ["attempt", "--node", self.config["data"], "--plan", os.path.join(training["dir"], "plan.json"),
                    "--out", os.path.join(training["dir"], "out"), "--sources", sources,
                    "--inspection", os.path.join(training["dir"], "inspection.json")]
            if self.verified and plan["method"] == "weight-space":
                args.append("--analytic")
            if training.get("export"):
                args.extend(("--model-dir", training["export"]["path"]))
            self.launch(training, args, "attempt")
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
            self.procs.pop(training["pid"], None)
            training["pid"] = None
            self.cut_outputs(training, "attempt")
            if code != 0:
                outcome = TRAINER_EXIT.get(code, "failed")
                if self.verified and code != 4 and self.keep_checkpoint(
                        training, "trainer attempt exited %d after its checkpoint" % code, exit=code):
                    return
                training["comparison_valid"] = code == 4
                reason = self.trainer_permission(training, "attempt")
                if reason:
                    self.blocked(reason)
                self.finish_training(training, outcome, reason or "trainer attempt exited %d" % code)
                return
            training["phase"] = "trained"
            phase = "trained"
        if self.verified and phase in ("trained", "prebuild", "reinspecting", "compacting", "evaluating", "checking",
                                      "ready", "kept"):
            self.advance_teacher_attempt(training, phase, busy)
            return
        if phase == "trained":
            if busy:
                self.set_state("waiting", "the inference service is busy")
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
            budget = os.path.join(training["dir"], "evaluate-budget.json")
            store.write_json(budget, self.evaluation_budget())
            args = ["evaluate", "--node", self.config["data"], "--payload", payload,
                    "--heldout", self.config["heldout"], "--seq-len", str(self.config["evaluate_seq_len"]),
                    "--windows", str(self.config["evaluate_windows"]), "--budget", budget]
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
            self.procs.pop(training["pid"], None)
            training["pid"] = None
            self.cut_outputs(training, "evaluate")
            if code != 0:
                reason = self.trainer_permission(training, "evaluate")
                if reason:
                    self.blocked(reason)
                self.finish_training(training, TRAINER_EXIT.get(code, "failed"), reason or "trainer evaluate exited %d" % code)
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
            training["comparison_valid"] = (
                figures["valid"] and figures["heldout_before"] is not None
                and figures["heldout_after"] is not None and figures["heldout_tokens"] is not None
                and figures["heldout_tokens"] >= self.config["margin"]["heldout_min_tokens"]
                and figures["gain"] is not None and figures["required"] is not None)
            if training["plan"]["method"] == "grow" and passed:
                self.adjust_growth_scale(training, "the grown candidate passed the gate")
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

    def current_teacher_binding(self, item):
        grant = self.teacher_grant()
        if grant is None or item["plan"]["method"] not in self.live_methods():
            raise ConfigError("the training grant no longer allows this method")
        if item.get("configuration") != self.effective_configuration():
            raise ConfigError("the effective training configuration changed")
        if item.get("authority_binding") and item["authority_binding"] != self.grant_binding(grant):
            raise ConfigError("the dedicated training authority changed")
        export = item.get("export")
        if export:
            try:
                valid_export = export == inputs.export_stamp(export["path"])
            except (OSError, ValueError, KeyError, TypeError):
                valid_export = False
            if not valid_export:
                raise ConfigError("the checked parent export changed")
        if not nodes.same_point(self.head, item["point"]):
            original = self.node.model(str(item["point"]["height"]))
            if not nodes.same_point(release_point(original), item["point"]):
                raise ConfigError("the original checked point is no longer an ancestor")
        if self.model_digest() != item["model"]:
            # Accepted history since O decides; a changed digest alone ends nothing.
            self.head_test(item)
            if item.get("commit") and not nodes.same_point(self.head, item.get("build_point")):
                raise KeepResult("the signed edit cannot change its application parent")
        try:
            benchmark = self.checked_benchmark(self.source_approvals())
        except (OSError, KeyError, ValueError, TypeError):
            raise ConfigError("the frozen benchmark is no longer verified") from None
        if benchmark != item["benchmark"]:
            raise ConfigError("the frozen benchmark changed")
        self.write_trainer_sources(item)
        return grant

    def head_test(self, item):
        """Classify the complete accepted history from the training point O to H.

        Returns on a verified disjoint path. Raises KeepResult on changed
        rules, a transition or structural landing, or an accepted access
        that intersects this edit's regions, and NodeError while the
        complete interval cannot be read."""
        origin = item["point"]
        items = self.node.edit_activity(nodes.number(origin["height"]))
        bad = nodes.NodeError("bad-reply", "the edit activity is incomplete or inconsistent")
        if not items or not isinstance(items[0].get("header"), dict):
            raise bad
        header = items[0]["header"]
        if not nodes.same_point(header.get("from"), origin) or not nodes.same_point(header.get("at"), self.head):
            raise nodes.NodeError("stale-reference", "the edit activity names another interval")
        raw = self.candidate_payload(item)[1]
        _, ours, structural = filing.payload_accesses(raw)
        edits, blocks, transition, live = {}, 0, False, 0
        repair = False
        for entry in items[1:]:
            if len(entry) != 1:
                raise bad
            if isinstance(entry.get("block"), dict):
                blocks += 1
                outcome = entry["block"].get("outcome")
                transition = transition or outcome == "activation"
                repair = outcome == "repair"
            elif isinstance(entry.get("edit"), dict):
                edit = entry["edit"]
                if edit.get("commit") in edits:
                    raise bad
                live += not blocks
                edits[edit["commit"]] = {"accepted": blocks > 0, "repair": repair,
                                         "declared": nodes.number(edit["accesses"]),
                                         "accesses": [], "changes": 0}
            elif isinstance(entry.get("part"), dict):
                part = entry["part"]
                record = edits.get(part.get("commit"))
                if record is None:
                    raise bad
                if "region" in part:
                    record["accesses"].append(filing.region_from_wire(part["region"]))
                elif "change" in part:
                    record["changes"] += 1
            else:
                raise bad
        accepted = [commit for commit, record in edits.items() if record["accepted"]]
        if (blocks != nodes.number(header["blocks"]) or live != nodes.number(header["live"])
                or len(accepted) != nodes.number(header["accepted"])
                or blocks != nodes.number(self.head["height"]) - nodes.number(origin["height"])
                or any(len(record["accesses"]) != record["declared"] for record in edits.values())):
            raise bad
        if header.get("from_rules") != header.get("rules"):
            raise KeepResult("the effective rules changed since the training point")
        if transition or any(edits[commit]["changes"] for commit in accepted):
            raise KeepResult("a structural change landed since the training point")
        if accepted and structural:
            raise KeepResult("an accepted edit landed beside this structural edit")
        overlap = [commit for commit in accepted
                   if any(filing.regions_intersect(mine, theirs) for mine in ours for theirs in edits[commit]["accesses"])]
        item["head_test"] = {"at": dict(self.head), "accepted": accepted, "overlap": overlap,
                             "rules": header.get("rules") if inputs.hash_ok(header.get("rules")) else None}
        if overlap:
            if (any(edits[commit]["repair"] for commit in overlap)
                    or (self.teacher_grant() or {}).get("rebase") is not True):
                raise KeepResult("An accepted edit wrote the same rows.")
            try:
                filing.payload_accesses(raw, ordinary_only=True)
            except ValueError as error:
                raise KeepResult(str(error)) from None

    @staticmethod
    def grant_binding(grant):
        return evidence.sha(json.dumps(grant, sort_keys=True).encode())

    def payload_limit(self, item):
        """The effective checked bound for reading this attempt's candidate payload.

        The attempt's one checked capacity document (its per-edit, block and,
        at zero bond, one-unit payload allowances, and the remaining memory)
        and the operator's memory cap, both halved to hold the candidate and
        its staged copy; never a fixed size."""
        try:
            document = nodes.attempt_capacity(item)
            bounds = [nodes.payload_room(document),
                      gate.integer_value(document["prices"]["memory_remaining"]),
                      int(self.memory_cap() * 10**9)]
        except (OSError, KeyError, TypeError, ValueError, nodes.NodeError):
            raise ConfigError("the attempt has no complete checked live capacity document") from None
        if any(value is None or value <= 0 for value in bounds):
            raise ConfigError("the checked capacity document has malformed live payload limits")
        return min(bounds[0], bounds[1] // 2, bounds[2] // 2)

    def candidate_payload(self, item):
        try:
            header, payload = inputs.checked_file(attempt_output(item, "edit-payload.nbe"),
                                                  self.payload_limit(item), keep=True)
        except ValueError:
            raise ConfigError("the candidate payload is unsafe or exceeds the checked live limits") from None
        return header, bytes(payload)

    def start_teacher_build(self, item, grant, *, rebuild=False):
        header, payload = self.candidate_payload(item)
        ref = {"id": payload_id(payload), "bytes": header["bytes"]}
        strict = item.get("strict_payload", item.get("payload"))
        if strict and strict != ref:
            raise ConfigError("the candidate payload changed")
        item["strict_payload"] = ref
        if self.fetched:
            item["fetched_dir"] = self.config["fetched"]["directory"]
        else:
            item["teacher_dir"] = self.config["teacher_dir"]
        item["authority_binding"] = self.grant_binding(grant)
        # Pin the trained bytes and grant even if the run is still open.
        self.require_finished_runs(item["inputs"])
        storage = self.config["limits"].get("storage_bytes")
        prior = item.get("stage")
        if storage is not None:
            # The attempt's own payload and any staged review are already
            # counted; staging charges only the new review directory.
            storage -= self.producer.storage_used()
            if storage <= 0 and not prior:
                raise ConfigError("the teacher service storage allowance is exhausted")
        # Until this attempt has staged its own review, a differing directory
        # for the same payload belongs to an ended attempt.
        staged = filing.stage(self.config["data"], dict(item, payload=ref), payload, grant, self.evidence, storage,
                              settings=self.review_settings(grant), replace=not prior)
        if self.fetched:
            store.write_json(os.path.join(self.contributor, "fetched-generation.json"), {
                "version": 1, "network": grant["network"], "fork": grant["fork"],
                "heldout": filing.hash_list(staged["heldout"])})
        item["stage"] = staged["dir"]
        item["review_digest"], item["review_heldout"] = staged["review"], staged["heldout"]
        item.pop("application", None)
        if not nodes.same_point(self.head, item["point"]):
            # A later application point: the complete path from O is checked
            # and a version 2 review for H is staged beside the original.
            self.head_test(item)
            application = nodes.application_capacity(self, item, ref)
            if item["head_test"]["overlap"]:
                payload = payload[:3] + b"\x01" + payload[4:]
                ref = {"id": payload_id(payload), "bytes": len(payload)}
                application.update(rebase=True, payload_id=ref["id"])
            if storage is not None:
                # The strict review just staged is stored now; the version 2
                # directory is charged against what is left beside it.
                storage = self.config["limits"]["storage_bytes"] - self.producer.storage_used()
            applied = filing.stage_application(self.config["data"], grant,
                                               {"dir": staged["dir"], "payload": item["strict_payload"],
                                                "point": item["point"]},
                                               payload, application, storage)
            item["application"] = {"dir": applied["dir"], "review": applied["review"],
                                   "original_review": applied["original_review"], "point": self.head.copy(),
                                   "payload": ref, "rebase": application["rebase"]}
            item["review_digest"] = applied["review"]
        if item.get("commit") and ref != item["payload"]:
            raise KeepResult("the signed payload no longer matches the application")
        item["payload"] = ref
        # Journal the dispatch first: a reply lost to a crash is recovered
        # from the node's admitted jobs, never dispatched again blindly.
        agent = self.agent_json(item, grant)
        # Staging can take time. Recheck before spending a rebuild or
        # recording a dispatch that would need reconciliation on restart.
        self.require_finished_runs(item["inputs"])
        if rebuild:
            item["rebuilds"] = item.get("rebuilds", 0) + 1
        item["build_dispatch"] = {"point": self.head.copy(), "payload": ref, "known": self.known_jobs(item)}
        item.pop("check_job", None)
        item.pop("gate_binding", None)
        self.save()
        # Admission rereads and hashes the whole staged review before it
        # answers, so the build waits as long as any other node call.
        try:
            reply = self.node.call("work", "build", "--agent", agent)
        except nodes.NodeError as error:
            if error.code == "too-large":
                item.pop("build_dispatch", None)
                raise self.size_refusal(item, None, "build admission", node_refusal(error, "work/build")) from None
            raise
        item["build_job"] = self.job_id(reply)
        item.pop("build_dispatch", None)
        item["build_point"] = self.head.copy()
        item["built_at"] = self.head["height"]
        item.pop("check_job", None)
        item.pop("gate_binding", None)
        self.record("build", cycle=item["cycle"], payload=ref["id"], job=item["build_job"])
        self.save()

    def review_settings(self, grant):
        """The checked catalog, gate sizing, margins and work budget of a review."""
        stamp = json.loads(store.private_read(self.work, ("teacher-catalog.json",), filing.REVIEW_LIMIT))
        catalog = stamp.get("review")
        if not isinstance(catalog, dict) or not catalog.get("documents"):
            raise ConfigError("the checked catalog export has no reviewable Document inventory")
        margin = self.config["margin"]
        device = grant["device_millis"] - grant["opening_millis"]
        if device <= 0:
            raise ConfigError("the training grant leaves no device time beyond its opening reservation")
        return {"catalog": catalog, "catalog_bytes": catalog["bytes"], "heldout_path": self.config["heldout"],
                "length": self.config["evaluate_seq_len"], "windows": self.config["evaluate_windows"],
                "margins": {"heldout_min_tokens": margin["heldout_min_tokens"], "factor": float(margin["factor"]),
                            "extra_ticks": margin["ticks"], "absolute_nats": float(margin["heldout_nats"]),
                            "relative": float(margin["heldout_relative"])},
                "budget": {"device_millis": device, "memory_bytes": int(self.memory_cap() * 10**9)}}

    def comparison(self, item):
        """The trainer's comparison in the gate's exact form, or ConfigError.

        Held-out sums are one integer tick total per window for parent and
        child (`heldout.loss_sums`). Validation sums are the integer ticks of
        the bound evaluation or of the attempt (analytic: exact 03 integers
        in the private recipe); a float loss is never converted."""
        reply = store.read_json(os.path.join(item["dir"], "evaluate.out"), None)
        validation = store.read_json(attempt_output(item, "local-eval.json"), None)
        recipe = store.read_json(attempt_output(item, "recipe.json"), None) or {}
        if not isinstance(reply, dict) or not isinstance(validation, dict):
            raise ConfigError("the trainer comparison is missing")
        heldout = dict(reply.get("heldout") or {})
        if "parent_window_ticks" not in heldout and isinstance(heldout.get("loss_sums"), list):
            pairs = heldout["loss_sums"]
            if not pairs or any(not isinstance(pair, list) or len(pair) != 2
                                or any(gate.integer_value(value) is None or gate.integer_value(value) < 0
                                       for value in pair) for pair in pairs):
                raise ConfigError("the trainer evaluation reports malformed per-window held-out tick sums")
            heldout["parent_window_ticks"] = [pair[0] for pair in pairs]
            heldout["child_window_ticks"] = [pair[1] for pair in pairs]
        if not isinstance(heldout.get("parent_window_ticks"), list):
            raise ConfigError("the trainer evaluation reports no per-window held-out tick sums")
        validation = dict(validation)
        analytic = recipe.get("analytic") if isinstance(recipe.get("analytic"), dict) else {}
        evaluated = reply.get("validation") if isinstance(reply.get("validation"), dict) else {}
        if item.get("rechecking") and "loss_before_ticks" not in evaluated:
            raise ConfigError("the fresh evaluation lacks validation measurements")
        if "loss_before_ticks" in evaluated:
            # The bound evaluation's integer sums on the application parent.
            if evaluated.get("targets") != validation.get("validation_targets"):
                raise ConfigError("the trainer evaluation measured different validation targets")
            validation["loss_before_ticks"] = evaluated["loss_before_ticks"]
            validation["loss_after_ticks"] = evaluated["loss_after_ticks"]
        if "loss_before_ticks" not in validation and "validation_before_ticks" in analytic:
            validation["loss_before_ticks"] = analytic["validation_before_ticks"]
            validation["loss_after_ticks"] = analytic["validation_after_ticks"]
        if "loss_before_ticks" not in validation:
            raise ConfigError("the trainer reports no integer validation tick sums")
        return {**reply, "heldout": heldout}, validation

    @staticmethod
    def job_id(reply):
        ident = reply["job_id"]
        if not inputs.hash_ok(ident):
            raise ConfigError("the node returned an invalid job ID")
        return ident

    def job_failure(self, item, status, stage):
        """KeepResult for a failed or cancelled job of this item, by its typed code."""
        code = status.get("error")
        operation = "work/build" if stage == "build" else "work/check-local"
        fallback = "payload exceeds the limit" if code == "too-large" else "job " + status["state"]
        reason = node_reason(operation, code, status.get("message") or fallback)
        if code == "too-large":
            # A confirmed size refusal of this exact payload: the result stays
            # pinned for one compact pass of the same delta.
            item["size_refused"] = {"payload": item["payload"], "job": status.get("job_id"), "stage": stage}
            self.record("size-refused", cycle=item["cycle"], payload=item["payload"]["id"], stage=stage, reason=reason)
        return KeepResult(reason)

    def size_refusal(self, item, job, stage, reason):
        """A typed too-large refusal of this exact unsigned build: journal it
        and follow the one compact pass, which keeps the result otherwise."""
        item["size_refused"] = {"payload": item["payload"], "job": job, "stage": stage}
        self.record("size-refused", cycle=item["cycle"], payload=item["payload"]["id"], stage=stage, reason=reason)
        return SizeRefusal(reason)

    def teacher_build_complete(self, item):
        status = self.node.job(item["build_job"])
        if status["state"] in filing.PENDING_STATES:
            return False
        if status["state"] in ("failed", "cancelled") and status.get("job_id") == item["build_job"]:
            if (status["state"] == "failed" and status.get("error") == "too-large"
                    and nodes.same_point(status.get("at"), item["build_point"])):
                reason = node_reason("work/build", "too-large", status.get("message") or "payload exceeds the limit")
                raise self.size_refusal(item, status.get("job_id"), "build", reason)
            raise self.job_failure(item, status, "build")
        if (status["state"] != "complete" or self.job_id(status) != item["build_job"]
                or not nodes.same_point(status.get("at"), item["build_point"])):
            raise ConfigError("the reviewed build did not complete at the checked point")
        return True

    def request_teacher_check(self, item):
        if not self.teacher_build_complete(item):
            return False
        ref = nodes.Node.ref("EditPayload", item["payload"]["id"], item["payload"]["bytes"])
        item["check_dispatch"] = {"point": item["build_point"], "build_job": item["build_job"],
                                  "known": self.known_jobs(item)}
        self.save()
        item["check_job"] = self.job_id(self.node.check_local(ref))
        item.pop("check_dispatch", None)
        self.save()
        return True

    @staticmethod
    def known_jobs(item):
        known = item.setdefault("jobs_seen", [])
        for key in ("build_job", "check_job"):
            if item.get(key) and item[key] not in known:
                known.append(item[key])
        del known[:-64]
        return list(known)

    def recover_dispatch(self, item):
        """Resolve a build or check dispatch whose reply was not saved.

        True once nothing is open: the admitted job is adopted, or the node's
        job list shows none was admitted. False while that is unresolved."""
        for key, job_key, operation in (("build_dispatch", "build_job", "work/build"),
                                        ("check_dispatch", "check_job", "work/check-local")):
            dispatch = item.get(key)
            if not dispatch:
                continue
            try:
                admitted = self.node.admitted_jobs()
            except nodes.NodeError as error:
                self.filing_notice(item, key, error.code, node_refusal(error, "jobs/list"))
                return False
            matches = [job for job in admitted if job.get("operation") == operation
                       and job.get("job_id") not in dispatch["known"] and nodes.same_point(job.get("at"), dispatch["point"])]
            if len(matches) > 1:
                self.filing_notice(item, key, "several admitted jobs match one dispatch")
                return False
            item.pop(key)
            if matches:
                item[job_key] = self.job_id(matches[0])
                if job_key == "build_job":
                    item["build_point"] = dict(dispatch["point"])
                    item["built_at"] = nodes.number(dispatch["point"]["height"])
                self.record("dispatch-recovered", cycle=item["cycle"], operation=operation, job=item[job_key])
            else:
                if job_key == "build_job":
                    item.pop("build_job", None)
                    item.pop("build_point", None)
                self.record("dispatch-unadmitted", cycle=item["cycle"], operation=operation)
            self.save()
        return True

    def teacher_verdict(self, item):
        status = self.node.job(item["check_job"])
        if status["state"] in filing.PENDING_STATES:
            return None
        if status["state"] in ("failed", "cancelled") and status.get("job_id") == item["check_job"]:
            raise self.job_failure(item, status, "local check")
        if (status["state"] != "complete" or self.job_id(status) != item["check_job"]
                or status.get("operation", "work/check-local") != "work/check-local"
                or not nodes.same_point(status.get("at"), item["build_point"])):
            raise ConfigError("the local check did not complete at the checked point")
        verdict = self.node.artifact(status)
        if not nodes.same_point(verdict.get("at"), item["build_point"]) or verdict.get("skipped") not in (False, None):
            raise ConfigError("the local verdict is skipped or has a different point")
        if verdict.get("valid") is not True:
            # Only a typed refusal is growth evidence; the free text is not.
            if (item["plan"]["method"] == "grow" and verdict.get("valid") is False
                    and verdict.get("refusal") in GROWTH_REFUSALS):
                self.adjust_growth_scale(item, plans.GROW_CHARGE_REFUSAL, refused=True)
                raise plans.PlanError(plans.GROW_CHARGE_REFUSAL)
            detail = verdict.get("detail") or "the node did not verify the candidate"
            raise ConfigError(node_reason("work/check-local", verdict.get("refusal") or "invalid", detail))
        # The 13 Verdict carries no payload or build: the loop started this
        # check job for the exact payload, and the node binds it to the build
        # and rechecks that binding when it reads the gate.
        self.checked_safety(verdict)
        return verdict

    @staticmethod
    def checked_safety(verdict):
        """Complete passing EditSafety of a successful local check, or ConfigError.

        A valid verdict alone is no pass: the checked child needs every
        permanent test and every applicable guard passing."""
        safety = verdict.get("safety")
        fields = {"child", "open_since", "tests", "covered", "outstanding", "permanent_pass", "guards_pass"}
        if not isinstance(safety, dict) or set(safety) != fields:
            raise ConfigError("the local check reports no complete safety evidence")
        counts = [gate.integer_value(safety[key]) for key in ("tests", "covered", "outstanding")]
        since = safety["open_since"]
        if (not inputs.hash_ok(safety["child"]) or any(value is None or value < 0 for value in counts)
                or counts[1] > counts[0] or counts[2] > counts[0]
                or (since is not None and (gate.integer_value(since) is None or gate.integer_value(since) < 0))
                or type(safety["permanent_pass"]) is not bool or type(safety["guards_pass"]) is not bool):
            raise ConfigError("the local check reports inconsistent safety evidence")
        if safety["permanent_pass"] is not True or safety["guards_pass"] is not True:
            raise ConfigError("the checked child fails a permanent test or guard")
        return safety

    def teacher_gate(self, item, verdict):
        safety = self.checked_safety(verdict)
        reply, validation = self.comparison(item)
        # Evaluation reads the immutable trainer output on the application
        # weights. Staging verifies that only the filing flag can differ.
        original = item.get("strict_payload", item["payload"])
        if (not isinstance(reply, dict) or reply.get("payload") != original["id"]
                or not isinstance(validation, dict) or validation.get("payload") != original["id"]
                or gate.integer_value(validation.get("bytes")) != item["payload"]["bytes"]
                or (reply.get("heldout") or {}).get("sha256") != item["benchmark"]["binary"]["sha256"]
                or (reply.get("heldout") or {}).get("index_sha256") != item["benchmark"]["index"]["sha256"]
                or (reply.get("heldout") or {}).get("generation") != item["benchmark"]["generation"]
                or (reply.get("heldout") or {}).get("seq_len") != self.config["evaluate_seq_len"]):
            raise ConfigError("the comparison is not bound to the exact edit and frozen benchmark")
        size = verdict.get("size")
        if not isinstance(size, dict) or gate.integer_value(size.get("parent_cells")) != item["model_size"]:
            raise ConfigError("the local check lacks verified size terms for this parent")
        if item["plan"]["method"] == "grow":
            grown = item["plan"]["growth"]
            delta = gate.integer_value(size.get("child_cells"))
            if (delta is None or delta - item["model_size"] != grown["added_cells"]
                    or gate.integer_value(size.get("charge")) != grown["charge"]):
                raise ConfigError("the checked growth size or charge differs from the plan")
        passed, reasons, figures = gate.verified(reply, validation, size, item["benchmark"]["targets"],
                                                self.config["evaluate_seq_len"], self.config["margin"])
        item["figures"], item["gate_passed"] = figures, passed
        item["comparison_valid"] = bool(figures)
        binding = {"build_job": item["build_job"], "check_job": item["check_job"], "point": item["build_point"],
                   "payload": item["payload"], "benchmark": item["benchmark"],
                   "configuration": item["configuration"], "authority": item["authority_binding"],
                   "inputs": evidence.sha(json.dumps(item["inputs"], sort_keys=True).encode()), "figures": figures,
                   "safety": safety}
        if passed:
            measurements = filing.gate_measurements(item, reply, validation, item["review_digest"],
                                                    item["benchmark"]["targets"] // self.config["evaluate_seq_len"])
            binding["measurements"] = evidence.digest(evidence.compact(measurements))
            filing.write_gate(self.config["data"], self.teacher_grant(), item, measurements)
            item["gate_binding"] = binding
            store.write_json(os.path.join(item["dir"], "gate.json"), binding)
            self.save()
        self.record("gate", cycle=item["cycle"], passed=passed, reasons=reasons, figures=figures)
        return passed, reasons

    @staticmethod
    def durable_checkpoint(training):
        """The published checkpoint of an attempt, {path, sha256}, or None.

        A checkpoint directory is renamed into place only once complete and is
        named by the SHA-256 of its checkpoint.json."""
        out = os.path.join(training["dir"], "out")
        try:
            names = sorted(os.listdir(out))
        except OSError:
            return None
        for name in names:
            digest = name.removeprefix("checkpoint-")
            if name == digest or not inputs.hash_ok(digest):
                continue
            path = os.path.join(out, name)
            try:
                with open(os.path.join(path, "checkpoint.json"), "rb") as handle:
                    raw = handle.read(filing.REVIEW_LIMIT + 1)
            except OSError:
                continue
            if len(raw) <= filing.REVIEW_LIMIT and hashlib.sha256(raw).hexdigest() == digest:
                return {"path": os.path.realpath(path), "sha256": digest}
        return None

    def keep_checkpoint(self, training, reason, **details):
        """Pin published weights for export recovery."""
        saved = self.durable_checkpoint(training)
        if saved is None:
            return False
        training["checkpoint"] = saved
        self.record("checkpoint", cycle=training["cycle"], sha256=saved["sha256"], **details)
        self.keep_training_result(training, reason)
        return True

    def rebuild_allowed(self, training):
        """Check the round's rebuild limit across phases and heads."""
        self.require_finished_runs(training["inputs"])
        if training.get("rebuilds", 0) >= self.config["commit_attempts"]:
            self.keep_training_result(training, "the local check could not keep up with the checked point")
            return False
        return True

    def keep_training_result(self, training, reason):
        """Keep a completed attempt refused for a reason other than its quality.

        Its payload, plan, inputs and review stay pinned in the training slot
        (never pruned); jobs and gate of the old point are dropped and the
        same result is rebuilt and checked at the current head after
        min(3600, poll x 2^(n-1)) seconds. Nothing counts as a tried method."""
        reason = bounded_reason(reason)
        kept = training.get("kept", 0) + 1
        for key in ("build_job", "check_job", "gate_binding", "rebuilds", "build_point", "built_at",
                    "build_dispatch", "check_dispatch"):
            training.pop(key, None)
        delay = min(3600, self.config["poll_seconds"] * 2 ** min(16, kept - 1))
        training.update(phase="kept", kept=kept, kept_reason=reason, kept_until=self.clock() + delay, pid=None)
        self.record("kept", cycle=training["cycle"], reason=reason, attempt=kept,
                    next="The same result is rebuilt and checked at the current head.")
        self.save()

    def start_compact(self, training, reason):
        """One checkpoint-only compact export per trained delta after a confirmed size refusal.

        The attempt is unsigned by construction. A second refusal, a
        result without a saved checkpoint or a moved parent (whose
        intervening activity the loop cannot yet authenticate) keeps the
        result under the ordinary nonquality rules instead."""
        compact = training.get("compact")
        if compact and compact.get("state") == "running" and compact.get("args"):
            # The journaled pass was stopped before it finished: resume that same request.
            training["phase"] = "compacting"
            self.save()
            self.launch(training, compact["args"], "reexport")
            return
        if compact:
            self.keep_training_result(training, reason + " (the compact payload was also refused for its size)")
            return
        local = store.read_json(attempt_output(training, "local-eval.json"), None) or {}
        saved = local.get("checkpoint") if isinstance(local, dict) else None
        if (not isinstance(saved, dict) or not isinstance(saved.get("path"), str)
                or not all(inputs.hash_ok(saved.get(key)) for key in ("sha256", "original_sha256"))):
            self.keep_training_result(training, reason + "; no saved checkpoint for a compact export")
            return
        if not nodes.same_point(self.head, training["point"]):
            self.keep_training_result(training, reason + "; a compact export at a moved parent needs "
                                      "checked intervening activity")
            return
        rejected = training["payload"]
        training["compact"] = {"rejected": rejected, "state": "running"}
        budget = os.path.join(training["dir"], "compact-budget.json")
        caps = self.attempt_caps(training)
        store.write_json(budget, {"seconds": caps["seconds"], "steps": caps["steps"], "memory_gb": caps["memory_gb"]})
        args = ["reexport", "--node", self.config["data"], "--checkpoint", saved["path"],
                "--checkpoint-sha256", saved["sha256"], "--original-sha256", saved["original_sha256"],
                "--rejected-id", rejected["id"], "--rejected-bytes", str(rejected["bytes"]),
                "--application-inspection", os.path.join(training["dir"], "inspection.json"),
                "--budget", budget, "--seq-len", str(self.config["evaluate_seq_len"]),
                "--windows", str(self.config["evaluate_windows"]), "--out", os.path.join(training["dir"], "compact")]
        training["compact"]["args"] = args
        training["phase"] = "compacting"
        # Journal the single pass before it starts; a restart resumes this same request.
        self.save()
        self.record("compact", cycle=training["cycle"], rejected=rejected["id"], reason=reason)
        self.launch(training, args, "reexport")

    def finish_compact(self, training, code):
        if code:
            self.cut_outputs(training, "reexport")
            training["compact"]["state"] = "failed"
            self.keep_training_result(training, "the compact export did not finish (exit %d)" % code)
            return
        result = store.read_json(os.path.join(training["dir"], "reexport.out"), None)
        self.cut_outputs(training, "reexport")
        rejected = training["compact"]["rejected"]
        if (not isinstance(result, dict) or result.get("replaces") != rejected["id"]
                or not inputs.hash_ok(result.get("payload")) or result["payload"] == rejected["id"]
                or type(result.get("bytes")) is not int or not 0 < result["bytes"] < rejected["bytes"]):
            raise ConfigError("the compact export is not a shorter replacement of the refused payload")
        training["compact"]["state"] = "done"
        training["output"] = "compact"
        # Fresh build, exact check, evaluation and gate for the new bytes.
        self.invalidate_comparison(training)
        for key in ("payload", "strict_payload", "stage", "build_job", "build_point", "built_at",
                    "review_digest", "review_heldout"):
            training.pop(key, None)
        training["phase"] = "trained"
        self.save()

    def invalidate_comparison(self, training):
        """Drop measurements of a parent that is no longer the head."""
        for name in ("evaluate.out", "evaluate.err", "gate.json"):
            try:
                os.unlink(os.path.join(training["dir"], name))
            except FileNotFoundError:
                pass
        for key in ("figures", "gate_passed", "comparison_valid", "gate_binding", "check_job"):
            training.pop(key, None)

    def start_application_inspection(self, training):
        """Inspect the live parent under the capacity document read afresh at the head."""
        pending = self.head.copy()
        path, document = nodes.capacity_at(self, training, pending)
        training["live_inspection"] = {"pending": pending}
        training["phase"] = "reinspecting"
        self.launch(training, ["inspect", "--node", self.config["data"], "--rules", document["rules"],
                               "--limits", path], "application-inspect")
        self.save()

    def finish_application_inspection(self, training, code):
        """Bind a fresh inspection of the live parent at the head it measured."""
        path = os.path.join(training["dir"], "application-inspect.out")
        inspection = store.read_json(path, None) if code == 0 else None
        self.cut_outputs(training, "application-inspect")
        pending = (training.get("live_inspection") or {}).get("pending")
        source = inspection.get("source") if isinstance(inspection, dict) else None
        binding = source.get("binding") if isinstance(source, dict) else None
        try:
            # The returned binding must equal the document read at that head.
            nodes.checked_inspection(self, training, inspection, pending)
            current = True
        except (KeyError, TypeError, ValueError, nodes.NodeError):
            current = False
        if (not current or not isinstance(binding, dict) or not nodes.same_point(source.get("head"), pending)
                or binding.get("rules", source.get("rules")) != training["parent"]["rules"]):
            training.pop("live_inspection", None)
            raise ConfigError("the live parent inspection is unavailable or lacks a current binding")
        saved = os.path.join(training["dir"], "application-inspection.json")
        store.write_json(saved, inspection)
        training["live_inspection"] = {"point": pending, "path": saved}
        training["phase"] = "prebuild"
        self.save()

    def queue_linked_retry(self, item):
        if item.get("comparison_valid") and not item.get("linked"):
            # A completed comparison failed on the live parent:
            # one linked strict run of the same plan follows.
            self.state["linked"] = {"origin_cycle": item["cycle"], "plan": item["plan"],
                                    "plan_source": item.get("plan_source"),
                                    "steering": item.get("steering"), "mix_method": item.get("mix_method")}
            item["next_step"] = "Retry training once on the current parent."
            self.record("linked-queued", cycle=item["cycle"])

    def advance_teacher_attempt(self, training, phase, busy):
        if busy and phase in ("trained", "prebuild", "kept"):
            self.set_state("waiting", "the inference service is busy")
            return
        try:
            if phase == "kept":
                if self.authority_waiting(training):
                    return
                exported = os.path.isfile(attempt_output(training, "edit-payload.nbe"))
                if exported:
                    self.require_finished_runs(training["inputs"])
                if self.clock() < training.get("kept_until", 0):
                    self.set_state("waiting", training["kept_reason"])
                    return
                if not exported:
                    # A pinned checkpoint without an export waits for export
                    # recovery; it is never retrained or pruned.
                    self.keep_training_result(training, training.get("kept_reason") or "the export is missing")
                    return
                training["phase"] = phase = "trained"
            if not self.recover_dispatch(training):
                return
            if "build_job" not in training and phase in ("prebuild", "checking"):
                training["phase"] = phase = "trained"
            if phase == "trained":
                grant = self.current_teacher_binding(training)
                retry = self.state.get("retry") or {}
                if retry.get("binding") == training["retry_binding"] and retry.get("failed_payloads"):
                    _, raw = self.candidate_payload(training)
                    if payload_id(raw) in retry["failed_payloads"]:
                        self.finish_training(training, "no-gain", "the payload already failed this gate")
                        return
                if "build_job" not in training or not nodes.same_point(self.head, training.get("build_point")):
                    rebuild = "build_job" in training
                    if rebuild and not self.rebuild_allowed(training):
                        return
                    self.start_teacher_build(training, grant, rebuild=rebuild)
                training["phase"] = "prebuild"
                self.set_state("evaluating")
                return
            if phase == "prebuild":
                self.set_state("evaluating")
                if not nodes.same_point(self.head, training["build_point"]):
                    if self.rebuild_allowed(training):
                        self.start_teacher_build(training, self.current_teacher_binding(training), rebuild=True)
                    return
                # The local check holds admission during verification. The
                # trainer's comparison first needs its checked model read.
                if not self.teacher_build_complete(training):
                    return
                if not nodes.same_point(self.head, training["point"]) and not nodes.same_point(
                        (training.get("live_inspection") or {}).get("point"), self.head):
                    # A moved parent is measured afresh: the same bytes on the live weights.
                    self.start_application_inspection(training)
                    return
                # The operator's memory cap and the reserved evaluation time;
                # the trainer intersects both with the checked live terms.
                budget = os.path.join(training["dir"], "evaluate-budget.json")
                store.write_json(budget, self.evaluation_budget())
                args = ["evaluate", "--node", self.config["data"], "--payload",
                        attempt_output(training, "edit-payload.nbe"), "--heldout", self.config["heldout"],
                        "--seq-len", str(self.config["evaluate_seq_len"]), "--windows",
                        str(self.config["evaluate_windows"]), "--no-exact",
                        "--inspection", os.path.join(training["dir"], "inspection.json"), "--budget", budget]
                device = training["plan"]["hyper"].get("device")
                if device:
                    args.extend(("--device", device))
                if nodes.same_point((training.get("live_inspection") or {}).get("point"), self.head):
                    # Each inspection names its own export. An explicit
                    # origin directory would override the live weights.
                    args.extend(("--application-inspection", training["live_inspection"]["path"]))
                elif training.get("export"):
                    args.extend(("--model-dir", training["export"]["path"]))
                training["phase"] = "evaluating"
                self.launch(training, args, "evaluate")
                return
            if phase == "compacting":
                if not training.get("pid"):
                    self.start_compact(training, "the compact export resumes")
                    return
                code = self.poll(training)
                if code is None:
                    if self.running_seconds(training) > self.config["caps"]["seconds"]:
                        self.end_process(training)
                        training["compact"]["state"] = "failed"
                        self.keep_training_result(training, "the compact export timed out")
                    return
                self.procs.pop(training["pid"], None)
                training["pid"] = None
                self.finish_compact(training, code)
                return
            if phase == "reinspecting":
                code = self.poll(training)
                if code is None:
                    if self.running_seconds(training) > self.config["evaluate_reserve_seconds"]:
                        self.end_process(training)
                        self.keep_training_result(training, "the live parent inspection timed out")
                    return
                self.procs.pop(training["pid"], None)
                training["pid"] = None
                self.finish_application_inspection(training, code)
                return
            if phase == "evaluating":
                code = self.poll(training)
                if code is None:
                    if self.running_seconds(training) > self.config["evaluate_reserve_seconds"]:
                        self.end_process(training)
                        self.keep_training_result(training, "the teacher evaluation did not finish in its reserve")
                    return
                self.procs.pop(training["pid"], None)
                training["pid"] = None
                if code:
                    self.cut_outputs(training, "evaluate")
                    if training.get("rechecking") and code == 4 and nodes.same_point(self.head, training["build_point"]):
                        # Evaluate returns no-gain for a completed validation
                        # comparison that fails on the application weights.
                        try:
                            self.current_teacher_binding(training)
                            if not nodes.same_point(self.node.head(), training["build_point"]):
                                raise KeepResult("the parent moved during validation")
                        except nodes.NodeError:
                            raise KeepResult("the application parent could not be verified") from None
                        training.update(comparison_valid=True, gate_passed=False)
                        self.queue_linked_retry(training)
                        self.state["training"] = None
                        self.finish_submission(training, False, "validation lost its improvement on the live parent",
                                               outcome="gate-failed")
                    elif training.get("rechecking"):
                        self.keep_training_result(training, "the live evaluation did not complete")
                    else:
                        self.finish_training(training, TRAINER_EXIT.get(code, "failed"), "the teacher evaluation failed")
                    return
                training["phase"] = "checking"
            if not nodes.same_point(self.head, training["build_point"]):
                if self.rebuild_allowed(training):
                    # The comparison measured the old parent: repeat the build, the
                    # exact check and the evaluation at the new point.
                    self.invalidate_comparison(training)
                    self.start_teacher_build(training, self.current_teacher_binding(training), rebuild=True)
                    training["phase"] = "prebuild"
                return
            if "check_job" not in training:
                self.request_teacher_check(training)
                return
            verdict = self.teacher_verdict(training)
            if verdict is None:
                return
            self.current_teacher_binding(training)
            passed, reasons = self.teacher_gate(training, verdict)
            if not passed:
                if training.get("rechecking"):
                    if not training.get("comparison_valid"):
                        raise KeepResult("the live comparison could not be verified")
                    self.queue_linked_retry(training)
                    self.state["training"] = None
                    self.finish_submission(training, False, ". ".join(reasons), outcome="gate-failed")
                    return
                self.finish_training(training, "gate-failed", ". ".join(reasons))
                return
            self.adjust_growth_scale(training, "the grown candidate passed the gate")
            training["local_check_passed"] = True
            training.pop("rechecking", None)
            training["phase"] = "prepare"
            training.setdefault("ready_at", self.clock())
            self.state["submission"] = training
            self.state["training"] = None
            self.state.pop("retry", None)
            self.save()
        except TeacherRunWait as wait:
            # Keep the original result, including any admitted jobs. A
            # readiness poll is not a failed build with exponential backoff.
            if str(wait) == evidence.RUN_UNAVAILABLE and self.clock() < training.get("kept_until", 0):
                # Lock contention alone cannot shorten an existing delay.
                self.set_state("waiting", training["kept_reason"])
                return
            if training.get("kept_reason") != str(wait):
                self.record("kept", cycle=training["cycle"], reason=str(wait),
                            next="Recheck the teacher runs before building the same result.")
            training.update(phase="kept", kept_reason=str(wait), kept_until=0)
            self.blocked(str(wait))
            self.save()
        except KeepResult as kept:
            self.keep_training_result(training, str(kept))
        except SizeRefusal as error:
            self.start_compact(training, str(error))
        except plans.PlanError as error:
            self.finish_training(training, "no-gain", str(error))
        except (ConfigError, ValueError, OSError, TypeError, KeyError) as error:
            message = str(error) if isinstance(error, ConfigError) else "the teacher build or evaluation evidence is invalid"
            if training.get("rechecking"):
                self.keep_training_result(training, message)
            else:
                self.finish_training(training, "refused", message)
        except nodes.NodeError as error:
            # A failed read or job leaves the completed result in place.
            self.note_permission(error)
            operation = "work/check-local" if training.get("check_dispatch") or training.get("check_job") else "work/build"
            if error.code == "human-action-required":
                self.wait_for_key(training)
                self.keep_training_result(training, node_refusal(error, operation) + " " + KEY_WAIT)
            elif error.code not in READ_RETRY:
                self.keep_training_result(training, node_refusal(error, operation))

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
            "method": plan.get("method"), "data": plan.get("data"),
            "rationale": None if self.verified else plan.get("rationale"),
            "model_size": item.get("model_size"), "gate_passed": item.get("gate_passed"),
            "comparison_valid": item.get("comparison_valid", False),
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
            "next": item.get("next_step") or NEXT_STEPS.get(item.get("outcome")),
            **({"kept": item["kept"]} if item.get("kept") else {}),
            **({"growth": plan["growth"]} if "growth" in plan else {}),
        }

    def finish_training(self, training, outcome, why):
        if outcome == "refused":
            why = bounded_reason(why)
        training["outcome"] = outcome
        if self.verified and training.get("retry_binding") and outcome in (
                "no-gain", "gate-failed", "refused", "out-of-budget", "failed"):
            binding = training["retry_binding"]
            retry = self.state.get("retry")
            if not retry or retry["binding"] != binding:
                retry = self.state["retry"] = {"binding": binding, "tried": [], "passes": 0}
            if outcome == "gate-failed" and training.get("payload"):
                failed = retry.setdefault("failed_payloads", [])
                ident = training["payload"]["id"]
                if ident not in failed:
                    failed.append(ident)
                    del failed[:-HISTORY_LINES]
            method = (training.get("plan") or {}).get("method")
            if method and method not in retry["tried"]:
                retry["tried"].append(method)
            methods = plans.round_methods(training.get("eligible", []), None,
                                          grow_blocked=bool(training.get("grow_blocked")))
            if not method or set(methods) <= set(retry["tried"]):
                retry["tried"] = []
                retry["passes"] = min(16, retry["passes"] + 1)
                retry["next_at"] = self.clock() + min(3600, self.config["poll_seconds"] * 2 ** (retry["passes"] - 1))
        self.append_history(self.history_entry(training, False, why))
        self.record("finish", cycle=training["cycle"], outcome=outcome, why=why, next=NEXT_STEPS.get(outcome))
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

    def node_signed_calls(self, submission, prepared, grant=None):
        """The work commit arguments of a commitment the node signed."""
        commit = prepared.get("commit") or {}
        if not prepared.get("authority") or not commit.get("id"):
            raise RuntimeError("work commit-prepare returned no node signature")
        calls = {"commit": commit["id"], "commit_ref": commit, "prepared": prepared["prepared"],
                 "authority": prepared["authority"], "register_by": prepared["register_by"],
                 "budget": self.filing_budget(prepared["author"])}
        if grant is not None:
            if (commit.get("type") != "Commitment" or not inputs.hash_ok(commit["id"])
                    or nodes.number(commit["bytes"]) <= 0 or not inputs.hash_ok(prepared["prepared"])):
                raise ConfigError("the node did not return a signed commitment reference")
            calls["budget"].update(expiry=str(grant["expiry"]), fee_cap=str(grant["fees"]))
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
            if grants[0].get("teacher_build") is not None:
                raise RuntimeError("an installed teacher grant requires teacher provisioning")
            grants[0]["build_payload"] = list(bytes.fromhex(ident))
            store.write_json(policy_path, policy)
        else:
            done = self.runner(list(provision) + [payload_path, ident], capture_output=True, timeout=600,
                               stdin=subprocess.DEVNULL)
            if done.returncode != 0:
                raise RuntimeError("the provision command exited %d" % done.returncode)
        return ident

    def work_approval(self):
        principal = self.node.call("node", "principal")
        approval = principal.get("work_approval")
        if (principal.get("principal") != self.config["principal"]
                or principal.get("work_account") != job_account(self.config["principal"])
                or not isinstance(approval, dict) or nodes.number(approval["height"]) != self.head["height"]
                or nodes.number(approval["expiry"]) <= self.head["height"]
                or nodes.number(approval["requests_remaining"]) <= 0
                or nodes.number(approval["device_millis_remaining"]) <= 0):
            raise ConfigError("the standalone node does not report usable dedicated work authority")
        return approval

    def agent_json(self, item=None, grant=None):
        account = job_account(self.config["principal"])
        if grant is not None:
            self.work_approval()
        else:
            try:
                approval = self.node.call("node", "principal").get("work_approval")
            except nodes.NodeError as error:
                if self.note_permission(error):
                    raise
                approval = None
            if approval is not None and int(approval.get("requests_remaining", 1)) < 1:
                raise RuntimeError("the approved work requests are used up: the owner raises them in the grant")
        budget = {"account": account, "key_id": 0, "requests": 4294967295,
                  "expiry": str(self.config["budget_expiry"]), "fee_cap": "0", "spend_cap": "0"}
        profile = "inert"
        if grant is not None:
            profile = "teacher-v1-" + item["payload"]["id"]
            budget["expiry"] = str(grant["expiry"])
        return json.dumps({"source": {"head": True}, "profile": profile, "budget": budget, "signals": 0},
                          separators=(",", ":"))

    def finish_submission(self, submission, submitted, why, verdict=None, network=None, outcome=None):
        submission["outcome"] = outcome or ("missed" if submitted else "not-registered")
        self.append_history(self.history_entry(submission, submitted, why, verdict, network))
        self.record("verdict", cycle=submission["cycle"], outcome=submission["outcome"], verdict=verdict,
                    why=why, network=network or {}, next=NEXT_STEPS.get(submission["outcome"]))
        self.state["submission"] = None
        self.save()
        self.prune()

    def keep_teacher_result(self, item, reason, signed=False, archive="unregistered"):
        """Keep a checked result refused for a reason other than its quality.

        The payload, plan, inputs and review stay. Every job, gate and
        preparation of the old head is dropped, so the result is rebuilt and
        rechecked at the current head and then filed again. SIGNED marks a
        commitment that is definitively unregistered (window closed with a
        checked absence) or closed without acceptance: its saved handoff
        moves aside under ARCHIVE, never resent. The retry waits
        min(3600, poll x 2^(n-1)) seconds for the n-th keep, and only the
        round's call limits and readiness clock renew."""
        reason = bounded_reason(reason)
        kept = item.get("kept", 0) + 1
        if signed:
            for name in ("calls-commit.json", "prepared.json", "receipt.json"):
                path = os.path.join(item["dir"], name)
                if os.path.exists(path):
                    os.replace(path, os.path.join(item["dir"], "%s.%s-%d" % (name, archive, kept)))
        for key in ("build_job", "check_job", "gate_binding", "commit", "register_by", "deadline",
                    "commit_attempts", "rebuilds", "preparation_wait_point", "build_point", "built_at",
                    "preparations", "ready_at", "intent", "sign_refusal", "sign_refusal_reason", "receipt", "reveals",
                    "window_missed", "notices", "build_dispatch", "check_dispatch", "burn", "fee", "send_after", "reveal_after"):
            item.pop(key, None)
        delay = min(3600, self.config["poll_seconds"] * 2 ** min(16, kept - 1))
        item.update(phase="prepare", kept=kept, kept_reason=reason, kept_until=self.clock() + delay)
        self.record("kept", cycle=item["cycle"], reason=reason, attempt=kept,
                    next="The same result is rebuilt and checked at the current head, then filed again.")
        self.save()

    def filing_notice(self, item, phase, code, reason=None):
        notices = item.setdefault("notices", [])
        key = phase + "/" + code
        if key not in notices:
            notices.append(key)
            del notices[:-32]
            self.record("filing-wait", cycle=item["cycle"], phase=phase, code=code,
                        **({"reason": reason} if reason else {}))

    def signing_ref(self, item):
        return nodes.Node.ref("EditPayload", item["payload"]["id"], item["payload"]["bytes"])

    def checked_preparation(self, item, prepared, grant, point):
        """The deadline and register_by of a signed preparation that matches
        the saved intent, or ConfigError."""
        deadline = prepared["deadline"]
        end = nodes.number(prepared["register_by"])
        if (not nodes.same_point(prepared.get("at"), point)
                or prepared.get("rebase") is not (item.get("application") or {}).get("rebase", False)
                or prepared.get("payload") != item["payload"]["id"]
                or nodes.number(prepared.get("payload_bytes")) != item["payload"]["bytes"]
                or prepared.get("author") != grant["account"] or prepared.get("payer") != grant["account"]
                or not nodes.number(point["height"]) < end < nodes.number(deadline["first"]) < nodes.number(deadline["last"])
                or grant["expiry"] < nodes.number(deadline["last"])):
            raise ConfigError("the node returned inconsistent signed preparation terms")
        return deadline, end

    def adopt_signed(self, item, prepared, grant):
        """Persist a signed preparation that matches the saved intent."""
        intent = item.get("intent") or {"point": (item.get("gate_binding") or {}).get("point")}
        deadline, end = self.checked_preparation(item, prepared, grant, intent["point"])
        saved = {key: value for key, value in prepared.items() if key != "filing"}
        store.write_json(os.path.join(item["dir"], "prepared.json"), {"ok": True, "data": saved})
        calls = self.node_signed_calls(item, saved, grant=grant)
        item.update(phase="signed", deadline=deadline, register_by=end, commit=calls["commit"])
        item.pop("sign_refusal", None)
        item.pop("sign_refusal_reason", None)
        item.pop("authority_wait", None)
        self.save()
        self.record("signed", cycle=item["cycle"], commit=calls["commit"], register_by=end)

    def session_hint(self, account):
        """Check for a new local approval or on-chain key. Only the node can authorize signing."""
        hint = {}
        if not account:
            return hint
        try:
            status = self.node.call("wallet", "session-status", timeout=2)
            # Approvals can predate the account's first session transaction.
            # Read at most one selector to detect a newly mined grant too.
            key = max(nodes.number(row["key_id"]) for row in status["approved_sessions"]
                      if row["account"] == account)
            hint["key"] = key
            selector = nodes.encode({"account": account, "key_id": key})
            session = self.node.call("wallet", "session-status", "--session", selector, timeout=2)["session"]
            if session["account"] == account and nodes.number(session["key_id"]) == key:
                hint["next"] = nodes.number(session["session_key_next_id"])
        except (nodes.NodeError, ValueError, TypeError, KeyError):
            # Missing approval, key or wallet access leaves the timed retry.
            pass
        return hint

    def wait_for_key(self, item):
        grant = self.training_grant() or {}
        account = grant.get("account")
        item["authority_wait"] = {"account": account, "hint": self.session_hint(account)}
        self.blocked(KEY_WAIT)

    def defer_for_key(self, item):
        self.wait_for_key(item)
        item["kept"] = item.get("kept", 0) + 1
        item["kept_until"] = self.clock() + self.retry_wait(item["kept"])

    def authority_waiting(self, item):
        wait = item.get("authority_wait")
        if not wait:
            return False
        if self.clock() < item["kept_until"]:
            current = self.session_hint(wait["account"])
            if not any(value > wait["hint"].get(key, -1) for key, value in current.items()):
                self.blocked(KEY_WAIT)
                return True
        item.pop("authority_wait")
        item.pop("kept_until")
        return False

    def recover_signing(self, item, grant):
        """A signing call whose outcome is open: only the non-signing lookup
        decides whether the node signed, and no second signing call is made
        until it proves the intent unsigned."""
        calls = store.read_json(os.path.join(item["dir"], "calls-commit.json"), None)
        prepared = store.read_json(os.path.join(item["dir"], "prepared.json"), None)
        if calls and prepared:
            # The signed handoff reached disk before the journal was updated.
            prepared = prepared["data"]
            item.update(phase="signed", commit=calls["commit"], deadline=prepared["deadline"],
                        register_by=nodes.number(prepared["register_by"]))
            self.save()
            return
        try:
            prepared = self.node.commit_prepare(self.signing_ref(item), recover=True)
        except nodes.NodeError as error:
            if error.code != "not-found":
                self.filing_notice(item, "prepare-signing", error.code, node_refusal(error, "work/commit-prepare"))
                return
            # No saved intent for this payload: the preparation never signed.
            refused = item.pop("sign_refusal", None)
            reason = item.pop("sign_refusal_reason", None)
            item["phase"] = "prepare"
            if refused == "human-action-required":
                self.keep_teacher_result(item, (reason + " " if reason else "") + KEY_WAIT)
            elif refused in SIGN_WAIT:
                item["preparation_wait_point"] = self.head.copy()
            self.record("unsigned", cycle=item["cycle"], code=refused)
            self.save()
            return
        if not isinstance(prepared, dict):
            self.filing_notice(item, "prepare-signing", "malformed recovery")
            return
        self.adopt_signed(item, prepared, grant)

    def recovery_state(self, item):
        """The node's FilingRecovery of the signed record, or None if unknown."""
        try:
            prepared = self.node.commit_prepare(self.signing_ref(item), recover=True)
        except nodes.NodeError as error:
            self.filing_notice(item, item["phase"], "recovery " + error.code)
            return None
        filing = prepared.get("filing") if isinstance(prepared, dict) else None
        commit = prepared.get("commit") if isinstance(prepared, dict) else None
        if (not isinstance(filing, dict) or not isinstance(commit, dict) or commit.get("id") != item["commit"]
                or not isinstance(filing.get("state"), str) or not isinstance(filing.get("queue_absent"), bool)
                or not isinstance(filing.get("retry_remaining"), bool)):
            self.filing_notice(item, item["phase"], "unverified recovery")
            return None
        return filing

    def resend_allowed(self, item, filing):
        """One identical resend in total, within the configured send count,
        and only on the node's proof that the record is not held, queued or
        included: a provably unsent record, or a node-authorized timeout."""
        if item.get("commit_attempts", 0) >= min(2, self.config["commit_attempts"]):
            return False
        if filing["state"] == "signed-unsent":
            return filing["queue_absent"] and filing.get("carried_at") is None
        return (filing["state"] == "timed-out" and filing["queue_absent"] and filing["retry_remaining"]
                and filing.get("carried_at") is None)

    def retry_wait(self, count):
        """min(3600, poll x 2^(i-1)) seconds before retry number COUNT."""
        return min(3600, self.config["poll_seconds"] * 2 ** min(16, max(0, count - 1)))

    def gate_current(self, item):
        """True if the recorded gate pass measured the current checked point."""
        saved = item.get("gate_binding") or {}
        return (bool(saved) and nodes.same_point(saved.get("point"), self.head)
                and saved.get("build_job") == item.get("build_job") and saved.get("check_job") == item.get("check_job"))

    def teacher_send(self, item, grant):
        """Send the signed record: the first send, or one proven identical resend."""
        if self.adopt_filed(item):
            return
        if item.get("commit_attempts", 0):
            if self.clock() < item.get("send_after", 0):
                return
            filing = self.recovery_state(item)
            if filing is None:
                return
            if not self.resend_allowed(item, filing):
                # Held, queued, included or not provably absent: observe only.
                item["phase"] = "filed"
                self.save()
                return
        if self.head["height"] + 1 > item["register_by"]:
            item["phase"] = "filed"
            self.save()
            return
        if not self.gate_current(item):
            # The pass measured an earlier point: the same signed bytes need a
            # fresh build and pass at this point before any send.
            if item.get("rebuilds", 0) >= self.config["commit_attempts"]:
                self.filing_notice(item, "signed", "rebuild limit before sending")
                item["phase"] = "filed"
                self.save()
                return
            self.start_teacher_build(item, grant, rebuild=True)
            item["phase"] = "signed-check"
            self.save()
            return
        calls = store.read_json(os.path.join(item["dir"], "calls-commit.json"))
        item["commit_attempts"] = item.get("commit_attempts", 0) + 1
        self.save()
        try:
            receipt = self.node.commit(json.dumps(calls["commit_ref"], separators=(",", ":")),
                                       json.dumps(calls["budget"], separators=(",", ":")),
                                       calls["prepared"], calls["authority"])
        except nodes.NodeError as error:
            # Whatever the code, the signed handoff stays: only the recovery
            # lookup can prove non-delivery, and a resend waits its turn.
            item["send_after"] = self.clock() + self.retry_wait(item["commit_attempts"])
            self.filing_notice(item, "signed", error.code)
            self.save()
            return
        try:
            matches = (isinstance(receipt, dict) and receipt.get("id") == item["commit"]
                       and nodes.number(receipt.get("register_by")) == item["register_by"])
        except ValueError:
            matches = False
        item["phase"] = "filed"
        if not matches:
            # An inconsistent receipt is an uncertain send: observe it.
            self.filing_notice(item, "signed", "receipt mismatch")
            self.save()
            return
        store.write_json(os.path.join(item["dir"], "receipt.json"), receipt)
        item["receipt"] = receipt
        self.save()
        self.record("filed", cycle=item["cycle"], commit=item["commit"])

    def advance_teacher_filing(self, item):
        phase = item["phase"]
        if phase == "prepare" and not self.is_stopped():
            if self.authority_waiting(item):
                return
            if self.clock() < item.get("kept_until", 0):
                self.blocked(item["kept_reason"])
                return
            self.set_state("waiting-window")
        try:
            if phase in TEACHER_RELEASE:
                if phase == "filed":
                    self.teacher_filed(item)
                else:
                    self.advance_teacher_release(item)
                return
            grant = self.current_teacher_binding(item) if phase != "prepare-signing" else self.teacher_grant()
            if phase == "prepare-signing":
                if grant is None:
                    self.filing_notice(item, phase, "no training grant")
                    return
                self.recover_signing(item, grant)
                return
            if not self.recover_dispatch(item):
                return
            signed = phase in ("signed", "signed-check")
            if self.is_stopped() and not (signed and item.get("commit_attempts", 0)):
                self.finish_submission(item, False, "training service stopped before registration",
                                       outcome="interrupted")
                return
            if self.is_stopped():
                item["phase"] = "filed"
                self.save()
                return
            if signed and self.head["height"] + 1 > item["register_by"]:
                item["phase"] = "filed"
                self.save()
                return
            if phase == "signed":
                self.teacher_send(item, grant)
                return
            if not signed:
                started = item.setdefault("ready_at", self.clock())
                if self.clock() - started > self.config["max_ready_seconds"]:
                    self.keep_teacher_result(item, "the result stayed unfiled for the readiness limit")
                    return
            if not nodes.same_point(self.head, item.get("build_point")):
                if not signed:
                    # Resume after the attempt itself. Rebuild, inspect and
                    # measure on this parent before asking for a signature.
                    self.invalidate_comparison(item)
                    item.pop("live_inspection", None)
                    item.update(phase="trained", rechecking=True)
                    self.state["training"], self.state["submission"] = item, None
                    self.save()
                    return
                if item.get("rebuilds", 0) >= self.config["commit_attempts"]:
                    if signed:
                        self.filing_notice(item, phase, "rebuild limit before sending")
                        item["phase"] = "filed"
                        self.save()
                        return
                    self.keep_teacher_result(item, "the checked point kept changing before filing")
                    return
                self.start_teacher_build(item, grant, rebuild=True)
                item["phase"] = "signed-check" if signed else "review-check"
                self.save()
                return
            if phase in ("review-check", "signed-check"):
                if "check_job" not in item:
                    self.request_teacher_check(item)
                    return
                verdict = self.teacher_verdict(item)
                if verdict is None:
                    return
                passed, reasons = self.teacher_gate(item, verdict)
                if not passed:
                    if signed and item.get("commit_attempts", 0):
                        item["phase"] = "filed"
                        self.save()
                        return
                    self.queue_linked_retry(item)
                    self.finish_submission(item, False, ". ".join(reasons), outcome="gate-failed")
                    return
                item["phase"] = "signed" if signed else "prepare"
                self.save()
                return
            if nodes.same_point(self.head, item.get("preparation_wait_point")):
                return
            saved = store.read_json(os.path.join(item["dir"], "gate.json"), None)
            if (not saved or saved != item.get("gate_binding") or saved["build_job"] != item["build_job"]
                    or saved["check_job"] != item["check_job"] or saved["payload"] != item["payload"]
                    or saved["benchmark"] != item["benchmark"] or saved["authority"] != self.grant_binding(grant)
                    or saved["configuration"] != self.effective_configuration()):
                # The pass does not bind this build: rebuild and check again.
                raise KeepResult("the recorded gate pass does not match the current build")
            if not nodes.same_point(saved["point"], self.node.head()) or self.teacher_verdict(item) is None:
                # The head moved since this poll's read: the next poll rebuilds.
                return
            prepared_count = item.get("preparations", 0)
            if prepared_count >= self.config["commit_attempts"]:
                self.keep_teacher_result(item, "the preparation limit of this round was reached")
                return
            # Journal the exact intent and count the call before dispatch.
            item["preparations"] = prepared_count + 1
            item["intent"] = {"point": saved["point"], "payload": item["payload"],
                              "gate": evidence.digest(evidence.compact(saved)), "preparation": prepared_count + 1}
            item["phase"] = "prepare-signing"
            self.save()
            try:
                prepared = self.node.commit_prepare(self.signing_ref(item), sign=True)
            except nodes.NodeError as error:
                # Any refusal is reconciled through the non-signing lookup
                # before another signing call.
                item["sign_refusal"] = error.code
                item["sign_refusal_reason"] = node_refusal(error, "work/commit-prepare")
                if error.code == "human-action-required":
                    self.wait_for_key(item)
                self.filing_notice(item, "prepare-signing", error.code, node_refusal(error, "work/commit-prepare"))
                self.save()
                return
            if not isinstance(prepared, dict):
                self.filing_notice(item, "prepare-signing", "malformed preparation")
                return
            self.adopt_signed(item, prepared, grant)
        except TeacherRunWait as wait:
            self.blocked(str(wait))
        except nodes.NodeError as error:
            self.filing_notice(item, item["phase"], error.code, node_refusal(error, "work/commit-prepare"))
        except KeepResult as kept:
            if item["phase"] in ("signed", "signed-check") and item.get("commit_attempts", 0):
                item["phase"] = "filed"
                self.save()
            else:
                self.keep_teacher_result(item, str(kept), signed=item["phase"] in ("signed", "signed-check"),
                                         archive="unsent")
        except (RuntimeError, ValueError, OSError, KeyError, TypeError) as error:
            reason = str(error) if isinstance(error, ConfigError) else "the filing evidence was invalid"
            current = item["phase"]
            if current in ("prepare-signing",) + TEACHER_RELEASE:
                # The signing outcome or a possible registration is open: keep observing.
                self.filing_notice(item, current, "invalid evidence")
            elif current in ("signed", "signed-check"):
                if item.get("commit_attempts", 0):
                    item["phase"] = "filed"
                    self.save()
                else:
                    self.filing_notice(item, current, "invalid evidence")
                    self.keep_teacher_result(item, reason, signed=True, archive="unsent")
            elif isinstance(error, ConfigError):
                # Changed authority, configuration or frozen inputs end this filing.
                self.finish_submission(item, False, reason, outcome="not-registered")
            else:
                # Missing or invalid local evidence never ends reuse.
                self.keep_teacher_result(item, reason)

    def teacher_filed(self, item):
        """A possibly sent record: observe it until the node's records settle it."""
        self.set_state("submitted")
        height = self.head["height"]
        status = None
        try:
            status = self.node.release_status(item["commit"])
        except nodes.NodeError as error:
            self.filing_notice(item, "filed", error.code)
        if status is not None:
            registration = status.get("registration") if isinstance(status, dict) else None
            if not isinstance(registration, dict) or registration.get("commit") != item["commit"]:
                self.filing_notice(item, "filed", "release status names another commitment")
                return
            registered = gate.integer_value(registration.get("registered"))
            if registered:
                item["phase"] = "registered"
                item["burn"] = registration.get("burn")
                item["fee"] = status.get("fee")
                self.save()
                self.record("registered", cycle=item["cycle"], height=registered)
                return
        if height + 1 <= item["register_by"]:
            # Registration can still occur: absence proves nothing, and only
            # the node's proof permits the one identical resend.
            if (item.get("commit_attempts", 0) < min(2, self.config["commit_attempts"])
                    and self.clock() >= item.get("send_after", 0)):
                filing = self.recovery_state(item)
                if filing is not None and self.resend_allowed(item, filing):
                    item["phase"] = "signed"
                    self.save()
            return
        filing = self.recovery_state(item)
        closed = filing is not None and (
            (filing["state"] in ("signed-unsent", "timed-out") and filing["queue_absent"]
             and filing.get("carried_at") is None)
            or (filing["state"] == "skipped" and filing.get("carried_at") is not None))
        if not closed:
            if height > item["register_by"] + self.config["verdict_grace_blocks"]:
                self.filing_notice(item, "filed", "registration unconfirmed past the grace period")
            return
        self.record("not-registered", cycle=item["cycle"], commit=item["commit"], state=filing["state"])
        self.keep_teacher_result(item, "the registration window closed without the filing", signed=True)

    def advance_teacher_release(self, item):
        """A checked registration: open in window, never close on elapsed time."""
        self.set_state("submitted")
        height = self.head["height"]
        deadline = item["deadline"]
        first, last = nodes.number(deadline["first"]), nodes.number(deadline["last"])
        try:
            status = self.node.release_status(item["commit"])
        except nodes.NodeError as error:
            self.filing_notice(item, item["phase"], error.code)
            if error.code in ("not-found", "wrong-branch", "stale-reference"):
                # The registration left the selected branch: observe it as filed.
                item["phase"] = "filed"
                self.save()
            return
        registration = status.get("registration") if isinstance(status, dict) else None
        label = status.get("phase") if isinstance(status, dict) else None
        if (not isinstance(registration, dict) or registration.get("commit") != item["commit"]
                or not gate.integer_value(registration.get("registered")) or not isinstance(label, str)):
            self.filing_notice(item, item["phase"], "release status does not match the registration")
            return
        attempt, occupied = registration.get("attempt"), registration.get("occupied")
        if label in TERMINAL_PHASES:
            if attempt != label or occupied is not False:
                self.filing_notice(item, item["phase"], "inconsistent terminal status")
                return
            self.teacher_terminal(item, status)
            return
        frozen = registration.get("deadline") if isinstance(registration.get("deadline"), dict) else {}
        if (attempt != "live" or occupied is not True or not nodes.same_point(registration.get("at"), self.head)
                or any(str(frozen.get(key)) != str(deadline[key]) for key in ("anchor", "start", "first", "last"))):
            self.filing_notice(item, item["phase"], "unverified release status")
            return
        if height >= last:
            # No opening is sent at or after last; the duty stays to a terminal status.
            if not item.get("window_missed"):
                item["window_missed"] = True
                self.save()
                self.record("opening-window-closed", cycle=item["cycle"], commit=item["commit"], height=height)
            if height >= last + self.config["verdict_grace_blocks"]:
                self.filing_notice(item, item["phase"], "no terminal status past the grace period")
            return
        if label == "opening-missing":
            self.filing_notice(item, item["phase"], "opening-missing")
            return
        if label not in OPENING_PHASES:
            if label == "stale-signals":
                # Inconsistent signed terms: stop automatic release and flag them.
                self.filing_notice(item, item["phase"], "stale-signals")
            elif label not in WAITING_PHASES:
                self.filing_notice(item, item["phase"], "unknown release phase")
            return
        latest = status.get("latest") if isinstance(status.get("latest"), dict) else None
        if latest is not None and latest.get("current_input") is True:
            # A matching disclosure: retry status only.
            if item["phase"] != "revealed":
                item["phase"] = "revealed"
                self.save()
            return
        if item["phase"] == "revealed":
            item["phase"] = "registered"
        if height + 1 < first:
            return
        key = "%s/%s" % ((latest or {}).get("id"), (latest or {}).get("draw"))
        reveals = item.setdefault("reveals", {})
        if reveals.get(key, 0) >= self.config["commit_attempts"]:
            self.filing_notice(item, item["phase"], "opening retries used for this draw")
            return
        if reveals.get(key) and self.clock() < item.get("reveal_after", 0):
            return
        reveals[key] = reveals.get(key, 0) + 1
        item["reveal_after"] = self.clock() + self.retry_wait(reveals[key])
        self.save()
        filed = store.read_json(os.path.join(item["dir"], "calls-commit.json"))
        try:
            reply = self.node.reveal_commit(item["commit"], json.dumps(filed["budget"], separators=(",", ":")))
        except nodes.NodeError as error:
            self.filing_notice(item, "opened", error.code)
            return
        item["phase"] = "revealed"
        self.save()
        self.record("revealed", cycle=item["cycle"], opening=(reply or {}).get("id") if isinstance(reply, dict) else None)

    def teacher_terminal(self, item, status):
        """A terminal status of the registered filing. Only acceptance or a
        measured quality failure ends reuse; any other closure keeps the
        result for a fresh check after backoff."""
        label = status["phase"]
        network = self.network_result(item, status)
        if label == "landed":
            self.finish_submission(item, True, "accepted", verdict="accepted", network=network, outcome="landed")
            return
        reason, refusal = refusal_reason(status)
        verdict = "cancelled" if label == "cancelled" else "forfeited"
        if label == "forfeited" and refusal in QUALITY_REFUSALS:
            if refusal in GROWTH_REFUSALS and (item.get("plan") or {}).get("method") == "grow":
                self.adjust_growth_scale(item, plans.GROW_CHARGE_REFUSAL, refused=True)
            self.finish_submission(item, True, reason, verdict=verdict, network=network, outcome="missed")
            return
        closed = {"commit": item["commit"], "verdict": verdict, "why": reason, "refusal": refusal,
                  "burn": network.get("burn"), "fees": network.get("fees")}
        item.setdefault("closed", []).append(closed)
        del item["closed"][:-HISTORY_LINES]
        self.record("closed", cycle=item["cycle"], **closed)
        self.keep_teacher_result(item, reason, signed=True, archive="closed")

    def advance_submission(self):
        submission = self.state.get("submission")
        if not submission:
            return
        height = self.head["height"]
        phase = submission["phase"]
        if self.verified:
            self.advance_teacher_filing(submission)
            return
        if phase in ("build", "building", "prepare", "signed") and not self.control()["run"]:
            # Nothing is filed yet: a stop ends it. Filed commitments stay tracked.
            if phase == "signed" and self.adopt_filed(submission):
                return
            self.finish_submission(submission, False, "stopped from control.json", outcome="interrupted")
            return
        if self.authority_waiting(submission):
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
                        if error.code == "human-action-required" and self.node_signs():
                            if not self.adopt_filed(submission):
                                self.defer_for_key(submission)
                                submission["phase"] = "build"
                                submission["rebuilds"] = 0
                                self.save()
                            return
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
                self.save()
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
                    self.record("commit-refused", cycle=submission["cycle"], code=error.code,
                                reason=node_refusal(error, "work/commit"))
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
                    if (self.verified and error.code in ("not-found", "wrong-branch", "stale-reference")
                            and height < submission["register_by"] and submission.get("commit_attempts", 0) < 2):
                        submission["phase"] = "signed"
                        self.save()
                        return
                    if height > submission["register_by"] + self.config["verdict_grace_blocks"]:
                        if self.verified and error.code == "not-found":
                            self.keep_teacher_result(submission, "the registration window closed without the filing",
                                                     signed=True)
                            return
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
                if self.verified:
                    try:
                        status = self.node.release_status(submission["commit"])
                    except nodes.NodeError as error:
                        self.filing_notice(submission, phase, error.code)
                        if error.code in ("not-found", "wrong-branch", "stale-reference"):
                            submission["phase"] = "filed"
                        return
                    tracked = status.get("registration") or {}
                    if tracked.get("commit") not in (None, submission["commit"]):
                        raise ConfigError("release status names another commitment")
                    if (status.get("latest") or {}).get("current_input") is True:
                        submission["phase"] = "revealed"
                        return
                if height < first - 1:
                    return
                if height > last - 1:
                    if self.verified:
                        self.filing_notice(submission, phase, "opening deadline passed")
                        submission["phase"] = "revealed"
                        return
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
                if self.verified and height < last:
                    try:
                        status = self.node.release_status(submission["commit"])
                    except nodes.NodeError as error:
                        if error.code in ("not-found", "wrong-branch", "stale-reference"):
                            submission["phase"] = "filed"
                        raise
                    if status.get("phase") == "draw-changed" or (status.get("latest") or {}).get("current_input") is False:
                        submission["phase"] = "registered"
                    return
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
                    reason, label = refusal_reason(status)
                    if label in GROWTH_REFUSALS and submission.get("plan", {}).get("method") == "grow":
                        self.adjust_growth_scale(submission, plans.GROW_CHARGE_REFUSAL, refused=True)
                    self.finish_submission(submission, True, reason,
                                           verdict="cancelled" if canonical == "cancelled" else "forfeited",
                                           network=network, outcome="missed")
                else:
                    self.finish_submission(submission, True, "no outcome by height %d (%s)" % (height, canonical),
                                           verdict="missed-window", network=network, outcome="missed")
                return
        except nodes.NodeError as error:
            self.note_permission(error)
            if self.verified:
                self.filing_notice(submission, phase, error.code)
            else:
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
        except nodes.NodeError as error:
            self.note_permission(error)
            return False
        prepared = (store.read_json(os.path.join(submission["dir"], "prepared.json"), None) or {}).get("data")
        if not isinstance(status, dict) or not status.get("registration") or not isinstance(prepared, dict):
            return False
        if self.verified:
            registration = status["registration"]
            if registration.get("commit") != calls["commit"] or not gate.integer_value(registration.get("registered")):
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
        except nodes.NodeError as error:
            self.note_permission(error)
        return network
