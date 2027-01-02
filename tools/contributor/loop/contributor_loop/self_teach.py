"""Supervise local teaching and recheck frozen teacher or fetched generations."""

import base64
import hashlib
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
from contextlib import nullcontext
from fractions import Fraction
from functools import cache
from pathlib import Path

from . import catalog as exam, chat, distill, evidence, inputs, node, sources, steer, store

DATA_TOOLS = Path(__file__).resolve().parents[2] / "data"
REFRESH_SECONDS = 120
SETTINGS = {"steer", "categories", "tokenizer", "interval_seconds", "heldout_fraction", "heldout_tokens"}
STEERING_FIELDS = {"state", "contributor", "exchange", "transport", "max_tokens", "poll_seconds", "nacre", "data",
                   "timeout_seconds", "remote_contributor", "remote_outbox", "remote_inbox", "instructions",
                   "reasoning_effort"}


@cache
def catalog_exporter():
    spec = importlib.util.spec_from_file_location("contributor_export_catalog", DATA_TOOLS / "export_catalog.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def checked_release(encoded, at):
    if not isinstance(encoded, str):
        raise ValueError("the node did not report a checked Release")
    raw = base64.b64decode(encoded + "=" * (-len(encoded) % 4), altchars=b"-_", validate=True)
    point = {"network": int.from_bytes(raw[2:6], "little"), "fork": int.from_bytes(raw[6:10], "little"),
             "block_id": raw[10:42].hex(), "height": int.from_bytes(raw[42:50], "little")}
    if len(raw) != 82 or raw[:2] != b"\x01\x00" or not node.same_point(point, at):
        raise ValueError("the Release belongs to another checked point")
    return evidence.digest(raw, "nacre/v1/release"), raw[50:82].hex()


def configure(value, base, config):
    if not isinstance(value, dict) or set(value) - SETTINGS:
        raise ValueError("self_teach must be an object with supported settings")
    settings = {}
    for key in ("steer", "categories", "tokenizer"):
        path = value.get(key)
        if not isinstance(path, str) or not path:
            raise ValueError("self_teach.%s must be a path" % key)
        settings[key] = os.path.abspath(os.path.join(base, path))
    interval, cap = value.get("interval_seconds", 300), value.get("heldout_tokens", 1000000)
    fraction = value.get("heldout_fraction", "0.1")
    if type(interval) is not int or not 1 <= interval <= 86400:
        raise ValueError("self_teach.interval_seconds must be in 1..86400")
    if isinstance(fraction, bool) or not isinstance(fraction, (str, int, float)):
        raise ValueError("invalid self_teach.heldout_fraction")
    if not re.fullmatch(r"[0-9]*(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?", str(fraction)):
        raise ValueError("self_teach.heldout_fraction must be a decimal fraction")
    parsed = Fraction(str(fraction))
    if not 0 < parsed < 1:
        raise ValueError("self_teach.heldout_fraction must be between zero and one")
    length, windows = config["evaluate_seq_len"], config["evaluate_windows"]
    minimum = config["margin"]["heldout_min_tokens"]
    if windows * length < minimum:
        raise ValueError("evaluation windows cannot meet the held-out target minimum")
    if type(cap) is not int or cap < ((minimum + length - 1) // length) * length + 1:
        raise ValueError("self_teach.heldout_tokens cannot meet the held-out target minimum")
    teacher, train, heldout = (config[key] for key in ("teacher_dir", "train", "heldout"))
    if not all(isinstance(path, str) and path for path in (teacher, train, heldout)):
        raise ValueError("teacher mode requires teacher_dir, train and heldout paths")
    root = os.path.dirname(os.path.abspath(train))
    expected = os.path.join(root, "heldout", "heldout.bin")
    if (os.path.dirname(teacher) != root or os.path.basename(teacher) in ("train", "heldout")
            or train != os.path.join(root, "train") or heldout != expected
            or any(os.path.lexists(path) and os.path.islink(path) for path in (root, teacher, train,
                                                                              os.path.dirname(heldout)))):
        raise ValueError("teacher_dir, train and heldout must share an isolated output root")
    protected = (config["data"], config["work"], settings["tokenizer"])
    resolved_root = os.path.realpath(root)
    if any(os.path.commonpath([resolved_root, os.path.realpath(path)]) == resolved_root for path in protected):
        raise ValueError("the teacher output root overlaps another approved root")
    settings.update(interval_seconds=interval, heldout_fraction=str(fraction), heldout_tokens=cap,
                    output=root)
    return settings


def configure_fetched(config, base):
    raw = config["fetched"]
    fields = ("directory", "steer", "tokenizer")
    if (config["teacher_dir"] is not None or config["self_teach"] is not None
            or not isinstance(raw, dict) or set(raw) != set(fields)
            or not all(isinstance(raw[key], str) and raw[key] for key in fields)):
        raise ValueError("fetched provisioning requires directory, steer and tokenizer without teacher settings")
    settings = {key: os.path.abspath(os.path.join(base, raw[key])) for key in fields}
    root = os.path.dirname(config["train"])
    if (config["train"] != os.path.join(root, "train")
            or config["heldout"] != os.path.join(root, "heldout", "heldout.bin")
            or any(os.path.islink(p) for p in (root, config["train"], os.path.dirname(config["heldout"]),
                                               settings["directory"]))):
        raise ValueError("fetched training and held-out streams must share one prepared root")
    protected = (config["data"], config["work"], settings["directory"], settings["tokenizer"])
    resolved = os.path.realpath(root)
    for path in protected:
        other = os.path.realpath(path)
        if os.path.commonpath([resolved, other]) in (resolved, other):
            raise ValueError("the fetched output root overlaps another approved root")
    if config["evaluate_windows"] * config["evaluate_seq_len"] < config["margin"]["heldout_min_tokens"]:
        raise ValueError("evaluation windows cannot meet the held-out target minimum")
    return dict(settings, output=root)


class Wait(RuntimeError):
    """The service is waiting for a checked local dependency or operator setting."""


def dependency_reason():
    # The preparer runs under the service interpreter, even with a separate trainer.
    try:
        from tokenizers import Tokenizer
    except ImportError as error:
        return "Python %s cannot import %s for teacher preparation. Restart with the training environment." % (
            sys.executable, error.name or "tokenizers")
    return None


def preparation_error(result, fallback):
    # Only the preparer's own bounded diagnostic belongs in public status.
    lines = (getattr(result, "stderr", None) or b"").decode(errors="replace").splitlines()
    for line in reversed(lines):
        if line.startswith(("prepare: ", "ModuleNotFoundError: ", "ImportError: ")):
            message = " ".join(line.split())
            if not re.search(r"(?i)authorization|bearer |api[_-]?key|password|secret|://", message):
                return Wait(message[:300])
    return Wait(fallback)


def preparation_failure(error, *, refresh=False):
    if isinstance(error, (Wait, distill.Ended, distill.ConfigError, sources.SourceError)):
        return str(error), None
    if isinstance(error, node.NodeError):
        if error.code == "permission-denied" and (reason := node.permission_reason((error.operation,))):
            return reason, error.operation
        code = error.code
    else:
        code = type(error).__name__
    if refresh:
        if code in ("timeout", "TimeoutExpired"):
            return "the frozen teacher benchmark check timed out", None
        if code in ("stale-reference", "wrong-branch", "stale-cursor"):
            return "the checked point changed during the teacher benchmark check", None
        return "the frozen teacher set could not be verified against the current exam inventory", None
    return "teacher preparation dependency failed (%s)" % code, None


class Producer:
    def __init__(self, config, contributor, node, clock, stopped, runner=subprocess.run):
        self.config = config
        self.fetched = config.get("provision") == "fetched"
        self.settings = config["fetched"] if self.fetched else config["self_teach"]
        self.contributor = contributor
        self.node = node
        self.clock = clock
        self.stopped = stopped
        self.runner = runner
        self.status_file = os.path.join(config["work"], "self-teach.json")
        self.log = store.BoundedLog(os.path.join(config["work"], "self-teach.log"), clock=clock)
        self.request_journal = evidence.Journal(contributor, config["env"], config["data"])
        self.catalog_file = os.path.join(config["work"], "teacher-catalog.json")
        self.catalog_lock = threading.Lock()
        self.lock_file = os.path.join(contributor, "teacher.lock")
        # Serialize the inventory and export as well as the preparer's own
        # publication lock. Polling only needs the short stamp lock.
        self.publish_lock = threading.Lock()
        self.distilling = False
        self.refresh_thread = None
        self.last_refresh = None
        self.refresh_error = None
        self.polled_point = None
        self.thread = None
        self.recheck = None
        self.finished = threading.Event()
        self.steering_stop = None
        self.shard_warnings = set()

    def report_shard(self, reason):
        if reason.startswith("Skipped teacher shard ") and reason not in self.shard_warnings:
            self.shard_warnings.add(reason)
            self.log.write("teacher-skipped", reason=reason)

    def status(self):
        status = {} if self.fetched else store.read_json(self.status_file, {}) or {}
        error = self.refresh_error
        if error:
            status.update(reason=error[0], permission=error[1])
        return status

    def reconsider(self):
        if self.fetched:
            return
        if self.recheck is not None and self.recheck.is_alive():
            return

        def recover():
            try:
                distill.enter_finished(self.config["teacher_dir"], self.contributor, self.report_shard,
                                       self.request_journal, wait=False)
            except (OSError, ValueError):
                return

        self.recheck = threading.Thread(target=recover, name="teacher-source-recovery", daemon=True)
        self.recheck.start()

    def tick(self, recover_only=False, *, point=None):
        if point is None and not recover_only:
            try:
                point = self.node.head()
            except node.NodeError:
                recover_only = True
        self.polled_point = None if recover_only else point
        current = self.invalidate_catalog(self.polled_point)
        if recover_only:
            self.reconsider()
            return
        if self.stop_requested() or (self.refresh_thread is not None and self.refresh_thread.is_alive()):
            return
        if (not self.fetched and (self.thread is None or not self.thread.is_alive())
                and self.clock() >= self.status().get("next_at", 0)):
            self.thread = threading.Thread(target=self.run, name="teacher-producer", daemon=True)
            self.thread.start()
            return
        if (not current and os.path.lexists(self.config["heldout"])
                and not node.same_point(point, self.last_refresh)):
            self.refresh_thread = threading.Thread(target=self.refresh_benchmark, args=(point,),
                                                   name="teacher-benchmark", daemon=True)
            self.refresh_thread.start()

    def clear_catalog(self):
        with self.catalog_lock:
            Path(self.catalog_file).unlink(missing_ok=True)

    def read_stamp(self):
        raw = store.private_read(self.config["work"], ("teacher-catalog.json",), inputs.REF_BYTES)
        stamp = store.decode_json(raw)
        if not isinstance(stamp, dict):
            raise ValueError("invalid teacher catalog stamp")
        return stamp

    def invalidate_catalog(self, point):
        with self.catalog_lock:
            if not os.path.lexists(self.catalog_file):
                return False
            try:
                stamp = self.read_stamp()
                if (node.same_point(stamp.get("point"), point)
                        and inputs.hash_ok(stamp.get("export_sha256"))
                        and stamp.get("inventory_sha256") == self.binding_digest()):
                    return True
            except (OSError, ValueError, TypeError, KeyError):
                pass
            Path(self.catalog_file).unlink(missing_ok=True)
            return False

    def refresh_benchmark(self, point):
        """Check a frozen set without issuing teacher requests or moving the production timer."""
        if not self.publish_lock.acquire(blocking=False):
            return
        try:
            # During distillation the producer already owns the durable lock.
            with nullcontext(True) if self.distilling else store.service_lock(self.lock_file) as held:
                if (not held or self.stop_requested() or not node.same_point(self.polled_point, point)
                        or self.invalidate_catalog(point)):
                    return
                self.last_refresh = point
                self.refresh_error = None
                with node.command_budget(min(REFRESH_SECONDS, self.config["caps"]["seconds"])), \
                        tempfile.TemporaryDirectory(prefix="teacher-refresh-", dir=self.config["work"]) as stage:
                    options = self.prepare_options()
                    catalog, at, digest, inventory = self.checked_catalog(stage, expected=point)
                    self.prepare(catalog, options, {"point": at, "export_sha256": digest, "inventory": inventory},
                                 refresh=True)
                    if not os.path.lexists(self.catalog_file):
                        raise Wait("the frozen teacher set needs its approved sources to check the exam inventory")
        except (Wait, OSError, ValueError, KeyError, IndexError, TypeError, node.NodeError,
                subprocess.TimeoutExpired) as error:
            self.clear_catalog()
            if not self.stop_requested():
                self.refresh_error = preparation_failure(error, refresh=True)
                self.log.write("teacher-wait", reason=self.refresh_error[0])
        finally:
            self.publish_lock.release()

    def running(self):
        return any(thread is not None and thread.is_alive() for thread in (self.thread, self.refresh_thread))

    def close(self):
        self.finished.set()
        if self.thread is not None:
            self.thread.join()
        if self.refresh_thread is not None:
            self.refresh_thread.join()

    def stop_requested(self):
        root = self.settings["directory"] if self.fetched else self.config["teacher_dir"]
        return (self.finished.is_set() or self.stopped()
                or os.path.lexists(os.path.join(root, "STOP"))
                or (self.steering_stop is not None and os.path.lexists(self.steering_stop)))

    def run(self):
        reason, completed, permission = None, 0, None
        try:
            with store.service_lock(self.lock_file) as held:
                if not held:
                    return
                completed = self.produce()
        except (Wait, distill.Ended, node.NodeError, OSError, ValueError, TypeError,
                KeyError, IndexError, subprocess.TimeoutExpired) as error:
            reason, permission = preparation_failure(error)
        # A cancelled pass leaves the previous schedule intact, so an already
        # due producer can resume immediately on restart.
        if self.stop_requested():
            return
        prior = self.status()
        failures = min(prior.get("failures", 0) + 1, 16) if reason else 0
        interval = self.settings["interval_seconds"]
        delay = max(interval, min(3600, interval * (2 ** max(0, failures - 1))))
        store.write_json(self.status_file, {"reason": reason, "completed": completed, "failures": failures,
                                           "next_at": self.clock() + delay, "permission": permission})
        if reason and reason != prior.get("reason"):
            self.log.write("teacher-wait", reason=reason)
        if completed:
            self.log.write("teacher-prepared", shards=completed)

    def steering_config(self):
        path = self.settings["steer"]
        value = store.read_json(path, None)
        if not isinstance(value, dict) or set(value) - STEERING_FIELDS:
            raise Wait("the teacher steering settings are unavailable")
        base = os.path.dirname(path)
        for key in ("nacre", "data", "contributor", "state", "instructions"):
            if key == "instructions" and key not in value:
                continue
            if not isinstance(value.get(key), str) or not value[key]:
                raise Wait("teacher steering settings need a path for %s" % key)
            value[key] = os.path.abspath(os.path.join(base, value[key]))
        if any(os.path.realpath(value[key]) != os.path.realpath(wanted) for key, wanted in
               (("nacre", self.config["nacre"]), ("data", self.config["data"]), ("contributor", self.contributor))):
            raise Wait("teacher production and filing need the same checked node")
        transport = value.get("transport")
        max_tokens, timeout = value.get("max_tokens"), value.get("timeout_seconds", 600)
        effort = value.get("reasoning_effort")
        if ((max_tokens is not None and (type(max_tokens) is not int or max_tokens <= 0))
                or type(timeout) is not int or not 1 <= timeout <= 3600
                or (effort is not None and not chat.effort_ok(effort))):
            raise Wait("teacher steering limits are invalid")
        if transport is not None and (not isinstance(transport, dict) or set(transport) != {"local"}
                                      or not isinstance(transport["local"], str)
                                      or os.path.realpath(os.path.join(base, transport["local"]))
                                      != os.path.realpath(self.config["data"])):
            raise Wait("teacher provisioning requires local steering")
        return value

    def stop_reason(self, settings, license_id, *, method_call=False):
        if self.finished.is_set() or self.stopped() or os.path.lexists(os.path.join(settings["state"], "STOP")):
            return "the teacher service is stopped"
        if os.path.lexists(os.path.join(self.config["teacher_dir"], "STOP")):
            return "the producer STOP file is present"
        policy = sources.load_policy(self.contributor)
        if policy is None or "teacher" not in policy["origins"] or license_id.casefold() not in policy["licenses"]:
            return "the standing source policy does not cover this teacher license"
        if policy["max_bytes"] is not None and policy["max_bytes"] < len('{"text":"x","model":"a","request_ids":["r"]}\n'):
            return "the standing source size allowance cannot hold a teacher record"
        cap = self.config["limits"].get("storage_bytes")
        if cap is not None and self.storage_used() >= cap:
            return "the teacher service storage allowance is exhausted"
        if method_call:
            try:
                distill.check_registry_capacity(self.contributor)
            except distill.Halted:
                return "the source registry is full"
        return None

    def storage_used(self):
        total = 0
        training = os.path.join(self.config["data"], "training")
        reviews = []
        if os.path.isdir(training):
            for name in os.listdir(training):
                parts = name.split("-")
                if len(parts) == 3 and parts[0] == "teacher" and all(inputs.hash_ok(value) for value in parts[1:]):
                    path = os.path.join(training, name)
                    if distill.valid_root(path):
                        reviews.append(path)
        if self.fetched:
            reviews.append(self.settings["directory"])
        for root in (self.settings["output"], self.config["work"], self.request_journal.root, *reviews):
            for directory, _, files in os.walk(root, followlinks=False):
                for name in files:
                    try:
                        total += os.lstat(os.path.join(directory, name)).st_size
                    except FileNotFoundError:
                        continue
        return total

    def command(self, tool, *args, timeout=None):
        command = [sys.executable, "-I", str(DATA_TOOLS / tool), *args]
        env = self.config["trainer_env"]
        if tool in ("export_catalog.py", "prepare.py") and args != ("--help",):
            env = dict(env or os.environ, NACRE_EXAM_INVENTORY_NODE=self.config["nacre"])
        return self.runner(command, capture_output=True, stdin=subprocess.DEVNULL,
                           env=env, umask=0o077,
                           timeout=min(timeout or self.config["caps"]["seconds"], node.command_time_left()))

    def binding_digest(self):
        """SHA-256 of the private checked catalog binding as it is now."""
        return evidence.sha(store.private_read(self.contributor, ("exam-catalog.json",), inputs.REF_BYTES))

    def check_head(self, point):
        if not node.same_point(point, self.node.head()):
            raise node.NodeError("stale-reference", "the checked point changed during exam inventory verification")

    def checked_catalog(self, directory, *, expected=None):
        catalog = os.path.join(directory, "catalog.jsonl")
        exporter = catalog_exporter()
        if os.path.lexists(catalog):
            os.unlink(catalog)

        def read():
            before = self.node.head()
            if expected is not None and not node.same_point(before, expected):
                raise Wait("the checked point changed before the teacher benchmark check")
            height = str(node.number(before["height"]))
            at = dict(before, height=height)
            page = self.node.call("work", "edit-activity", "--source", "head", "--after", height, "--limit", 1)
            header = page["items"][0]["header"]
            if not node.same_point(header["at"], before):
                self.check_head(before)
                raise ValueError("the checked activity header names another point")
            source = json.dumps({"at": at}, separators=(",", ":"))
            encoded = self.node.model(source)
            self.check_head(before)
            release, manifest = checked_release(encoded, before)
            if header["model"] != manifest:
                raise ValueError("the checked activity and Release name different manifests")

            def check_binding(binding):
                if (not node.same_point(binding["at"], before) or binding["rules"] != header["rules"]
                        or binding["release"] != release or binding["manifest"] != manifest
                        or binding["tokenizer"] != exam.TOKENIZER_ID):
                    raise ValueError("the exam inventory disagrees with checked activity, Release or tokenizer")

            try:
                binding, byte_count = exporter.publish_inventory(
                    self.config["data"], self.node.exam_inventory(at), check_binding,
                    lambda: self.check_head(before), self.node.exam_document,
                )
                # The published binding must name this exact checked point.
                raw = store.private_read(self.contributor, ("exam-catalog.json",), inputs.REF_BYTES)
                supplied = store.decode_json(raw)
                if not isinstance(supplied, dict) or not node.same_point(supplied.pop("point", None), before):
                    raise ValueError("stale inventory")
            except (OSError, ValueError, KeyError, IndexError, TypeError):
                raise Wait("the complete checked exam inventory is unavailable at the current point") from None
            result = self.command("export_catalog.py", self.config["data"], "--out", catalog)
            self.check_head(before)
            if result.returncode or not os.path.isfile(catalog) or not os.path.getsize(catalog):
                raise Wait("the private export of the checked exam inventory is missing or empty")
            try:
                verified = exporter.Inventory(self.config["data"])
                if verified.index_header != binding:
                    raise ValueError("the fresh private export binding changed")
                digest = hashlib.sha256()
                documents = [row["id"] for row in verified.checked_rows(catalog, digest)]
                verified.check_current()
                if len(documents) != node.number(binding["total"]):
                    raise ValueError("the fresh private export is incomplete")
                exported, listed = exam.read_export(catalog)
                supplied["additional_documents"] = sorted(supplied["additional_documents"])
                if (exported != supplied or listed != sorted(documents)
                        or not set(exported["additional_documents"]) <= set(listed)
                        or self.binding_digest() != evidence.sha(raw)):
                    raise ValueError("catalog binding changed")
            except (OSError, ValueError, KeyError, TypeError):
                raise Wait("the checked exam inventory changed or could not be verified") from None
            self.check_head(before)
            self.review_catalog = {"network": before["network"], "fork": before["fork"], "pool": binding["pool"],
                                   "tokenizer": binding["tokenizer"], "documents": documents, "bytes": byte_count}
            self.catalog_binding = evidence.sha(raw)
            self.log.write("teacher-inventory", point=before, documents=len(documents), digest=binding["digest"])
            files = [list(verified.binding_stamp), list(verified.index_stamp)]
            return catalog, before, digest.hexdigest(), {"binding": binding, "files": files}

        try:
            try:
                return read()
            except node.NodeError as error:
                if error.code not in ("stale-cursor", "stale-reference", "wrong-branch"):
                    raise
                self.clear_catalog()
                return read()
        except (Wait, OSError, ValueError, KeyError, IndexError, TypeError, node.NodeError, subprocess.TimeoutExpired):
            self.clear_catalog()
            raise

    def check_binding(self, binding):
        point = binding["point"]
        self.check_head(point)
        inventory = catalog_exporter().Inventory(self.config["data"])
        saved = binding["inventory"]
        if (inventory.index_header != saved["binding"]
                or [list(inventory.binding_stamp), list(inventory.index_stamp)] != saved["files"]):
            raise ValueError("the private exam inventory changed")
        inventory.check_current()

    def benchmark_binding(self, frozen, point):
        try:
            stamp = self.read_stamp()
            if (stamp.get("generation") != frozen["generation"] or stamp.get("sha256") != frozen["catalog"]
                    or not inputs.hash_ok(stamp.get("export_sha256")) or not node.same_point(stamp.get("point"), point)
                    or stamp.get("inventory_sha256") != self.binding_digest()):
                raise ValueError("the current exam inventory has not checked the frozen generation")
            self.check_binding(stamp)
        except (OSError, ValueError, KeyError, TypeError) as error:
            raise node.NodeError("stale-reference", "the frozen generation awaits a current exam inventory") from error

    def prepare_options(self):
        reply = self.command("prepare.py", "--help", timeout=30)
        flags = ("--registry", "--evaluate-seq-len", "--evaluate-windows", "--heldout-min-tokens")
        if reply.returncode or any(flag.encode() not in reply.stdout for flag in flags):
            raise preparation_error(reply, "the installed preparer does not support verified teacher preparation")
        margin = self.config["margin"]
        options = ["--registry", sources.path(self.contributor),
                   "--evaluate-seq-len", str(self.config["evaluate_seq_len"]),
                   "--evaluate-windows", str(self.config["evaluate_windows"]),
                   "--heldout-min-tokens", str(margin["heldout_min_tokens"])]
        if self.fetched:
            return options
        return options + ["--heldout-fraction", self.settings["heldout_fraction"],
                          "--heldout-tokens", str(self.settings["heldout_tokens"])]

    def approvals(self):
        if self.fetched:
            return inputs.fetched_approvals(self.config, self.contributor)
        return inputs.teacher_approvals(self.contributor, self.config["teacher_dir"], self.request_journal)

    def prepare(self, catalog, options, binding, *, refresh=False):
        if self.stop_requested():
            return 0
        approvals = self.approvals()
        if not approvals or self.stop_requested():
            if not approvals:
                self.clear_catalog()
            return 0
        original = inputs.frozen(self.config, approvals) if refresh else None
        self.check_binding(binding)
        if self.fetched:
            if not refresh or not original:
                raise Wait("fetched provisioning requires an existing frozen generation")
            split = original["split"]
            options = options + ["--heldout-fraction", split["fraction"], "--heldout-tokens", str(split["tokens"])]
            if "max_records" in split:
                options.extend(["--max-docs", str(split["max_records"])])
            mode = ["--fetched", self.settings["directory"]]
        else:
            mode = ["--add-teacher", self.config["teacher_dir"]]
        result = self.command("prepare.py", *mode,
                              "--tokenizer", self.settings["tokenizer"], "--catalog", catalog,
                              "--out", self.settings["output"], *options, "--only", *sorted(approvals))
        try:
            report = json.loads(result.stdout)
        except (ValueError, TypeError):
            raise preparation_error(result, "teacher preparation did not return a checked result") from None
        if (not isinstance(report, dict) or result.returncode or report.get("fatal")
                or report.get("catalog") != binding["export_sha256"]
                or (self.fetched and (report.get("rejected") != [] or not report.get("train")))):
            raise preparation_error(result, "preparation refused the current generation")
        self.check_binding(binding)
        if os.path.lexists(self.config["heldout"]):
            current = self.approvals()
            frozen = inputs.frozen(self.config, current)
            if ((refresh and frozen != original) or report.get("heldout_generation") != frozen["generation"]
                    or not node.same_point(binding["point"], self.node.head())
                    or self.binding_digest() != self.catalog_binding):
                origin = "fetched" if self.fetched else "teacher"
                raise Wait("the frozen %s set has not been checked against the current catalog" % origin)
            self.check_binding(binding)
            # The stamp keeps the catalog the held-out set was frozen with; the
            # current export only rechecks that original generation.
            with self.catalog_lock:
                if self.stop_requested():
                    return 0
                if refresh:
                    node.command_time_left()
                    if not node.same_point(binding["point"], self.polled_point):
                        raise Wait("the checked point changed during the teacher benchmark check")
                store.write_json(self.catalog_file, {**binding, "sha256": frozen["catalog"],
                                                     "inventory_sha256": self.catalog_binding,
                                                     "generation": frozen["generation"], "review": self.review_catalog})
                self.refresh_error = None
        return len(report.get("added") or {})

    def produce(self):
        root = self.config["teacher_dir"]
        try:
            self.invalidate_catalog(self.node.head())
        except node.NodeError:
            self.clear_catalog()
            raise
        os.makedirs(self.settings["output"], mode=0o700, exist_ok=True)
        if not distill.valid_root(self.settings["output"]):
            raise Wait("teacher provisioning requires a private output root")
        os.makedirs(root, mode=0o700, exist_ok=True)
        distill.enter_finished(root, self.contributor, self.report_shard, self.request_journal)
        if self.stop_requested():
            return 0
        options = self.prepare_options()
        with tempfile.TemporaryDirectory(prefix="teacher-catalog-", dir=self.config["work"]) as stage:
            export = None

            def refresh():
                nonlocal export
                head = self.node.head()
                try:
                    if (export and node.same_point(head, export[1])
                            and self.binding_digest() == self.catalog_binding):
                        # A refresh has its own staging directory. Its inventory
                        # files may have replaced those of this cached export.
                        self.check_binding({"point": head, "inventory": export[3]})
                        return export
                except (OSError, ValueError):
                    pass
                self.invalidate_catalog(head)
                export = None
                export = self.checked_catalog(stage)
                return export

            def prepare_checked():
                with self.publish_lock:
                    try:
                        catalog, point, digest, inventory = refresh()
                        return self.prepare(catalog, options, {"point": point, "export_sha256": digest,
                                                              "inventory": inventory})
                    except (Wait, OSError, ValueError, KeyError, IndexError, TypeError, node.NodeError,
                            subprocess.TimeoutExpired):
                        self.clear_catalog()
                        raise

            count = prepare_checked()
            steer_settings = self.steering_config()
            self.steering_stop = os.path.join(steer_settings["state"], "STOP")
            categories = distill.load_categories(self.settings["categories"])
            categories["yield_to"] = self.config["steer"]["outbox"]
            if shutil.disk_usage(self.settings["output"]).free <= 2 * chat.MAX_REPLY_BYTES + distill.MAX_SHARD_BYTES:
                raise Wait("insufficient free space for a completed teacher shard")
            reason = self.stop_reason(steer_settings, categories["license"])
            if reason:
                raise Wait(reason)
            policy = sources.load_policy(self.contributor)
            if policy and policy["max_bytes"] is not None:
                categories["shard_bytes"] = min(distill.MAX_SHARD_BYTES, policy["max_bytes"])
            client = chat.Client(self.config["nacre"], self.config["data"], steer_settings["state"],
                                 timeout=categories["request_seconds"], env=self.config["env"],
                                 journal=self.request_journal)
            client.stop_reason = lambda: self.stop_reason(steer_settings, categories["license"], method_call=True)
            client.stopped = lambda: client.stop_reason() is not None
            ended = []
            preparation_wait = None

            def before_shard():
                with self.publish_lock:
                    refresh()

            def published(_):
                nonlocal count, preparation_wait
                if self.stop_requested():
                    return
                try:
                    count += prepare_checked()
                    preparation_wait = None
                except (Wait, ValueError, node.NodeError) as error:
                    preparation_wait = type(error).__name__

            with self.publish_lock:
                self.distilling = True
            try:
                distill.run(client, self.contributor, categories, root,
                            until=self.clock() + self.config["caps"]["seconds"], clock=self.clock,
                            log=lambda _: None, ended=ended, on_shard=published, before_shard=before_shard,
                            sleep=self.finished.wait)
            finally:
                with self.publish_lock:
                    self.distilling = False
            if self.stop_requested():
                return count
            if preparation_wait or not count:
                count += prepare_checked()
            if ended and not count:
                raise Wait("teacher dispatch paused before producing a usable shard")
            return count

    def steering(self, request):
        settings = self.steering_config()
        client = chat.Client(self.config["nacre"], self.config["data"], settings["state"],
                             timeout=min(settings.get("timeout_seconds", 600),
                                         max(1, int(request["deadline"] / 1000 - self.clock()))),
                             env=self.config["env"],
                             journal=self.request_journal)
        original = client.stopped
        client.stopped = lambda: (self.finished.is_set() or self.stopped() or original()
                                  or self.clock() >= request["deadline"] / 1000)
        instructions = steer.read_instructions(settings["instructions"]) if settings.get("instructions") else None
        planner = steer.Steering(client, max_tokens=settings.get("max_tokens"), instructions=instructions,
                                 reasoning_effort=settings.get("reasoning_effort"), clock=self.clock)
        return planner.answer(request)
