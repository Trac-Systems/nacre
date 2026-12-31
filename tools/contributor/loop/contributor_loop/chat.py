"""Model requests through the local node.

The loop never reads models.json and never holds or sends the key. The node
is the one source of truth for the person's model list:

* `nacre --json agent models --data DATA` gives the checked list (IDs, roles
  and max_in_flight, never the endpoint, the key file or a header), the
  steering choice in force as the dashboard shows it, the models that plan
  unattended attempts under that choice, in order, and the teacher models;
* `nacre --json agent contributor|teacher --data DATA` sends one request
  through the node's own client: the one configured endpoint, the shared
  scheduler with each model's max_in_flight counted across every caller,
  Retry-After and backoff kept per model, one request ID receipt per step,
  and the refusal of a reply that names another model or holds the key in
  any form.

Without models.json the node reports no models, and the loop sends nothing.
A refusal of the node carries a fixed message and never a value of the
file, so it can be logged as it is.
"""

import hashlib
import json
import os
import queue
import re
import subprocess
import threading
import time
from contextlib import contextmanager

from . import evidence, plan as plans, store

ROLES = ("contributor", "teacher")
# The node's own limit applies too; this bounds the wait for its answer.
NODE_MARGIN_SECONDS = 60
# The node prints a model's reply as one JSON envelope of at most 16 MiB,
# escapes and newline included, and reads a job of at most 16 MiB.
MAX_REPLY_BYTES = 16 << 20
MAX_JOB_BYTES = 16 << 20
# A reasoning effort as the node passes it on: a short word.
EFFORT = re.compile(r"^[A-Za-z0-9_-]{1,32}$")
# The node's fixed refusals: no place free for the model right now, and a
# job that breaks a job rule (its run cannot continue at that step).
CAPACITY_TEXT = "capacity is unavailable"
CAPACITY_CODE = "limit-exceeded:"
POLICY_TEXT = "breaks a job rule"
# A request or its reply over an interface limit: a reply comes after its
# request reached the model, and asking again gets the same refusal.
TOO_LARGE_CODE = "too-large:"
# A request that failed otherwise, such as "unverified: The development
# request did not produce a verified result.", is asked again UNCHANGED (same
# run, step and body) up to RETRIES times. After a timeout, a lost
# connection, a server error or an overload reply that may have been
# processed, the outcome is unknown and the node admits that identical
# request again under the same idempotency key. After a complete reply it
# could not accept (a finish other than "stop", no text, a client error
# status) it refuses the retry by a job rule before sending anything, and
# the run cannot continue at that step. The waits are 5, 10 and 20 s with
# jitter of up to a quarter, slept in slices of at most PAUSE_SECONDS so a
# STOP file or a stop signal ends them.
RETRIES = 3
RETRY_SECONDS = 5.0
MAX_RETRY_SECONDS = 60.0
PAUSE_SECONDS = 1.0


class AccessError(RuntimeError):
    """The node refused the request or could not be asked; nothing was answered."""


class Stopped(AccessError):
    """The STOP file is present: nothing is sent."""


class Invalid(AccessError):
    """The node accepted a reply the loop cannot record (no request ID it can keep)."""


class Unsendable(AccessError):
    """The job is larger than the node reads: it is not sent."""


class CapacityRefusal(AccessError):
    """The node returned its capacity refusal envelope."""


def bounded_run(command, *, input, timeout, start_new_session, env=None):
    """Write the job and drain the two pipes concurrently with bounded storage."""
    process = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, env=env, start_new_session=start_new_session)
    completed = queue.Queue()

    def write():
        with process.stdin as pipe:
            try:
                pipe.write(input)
            except BrokenPipeError:
                pass

    def read(pipe, keep):
        output = bytearray()
        remaining = MAX_REPLY_BYTES
        with pipe:
            while True:
                chunk = pipe.read1(min(65536, remaining + 1))
                if not chunk:
                    return output
                remaining -= len(chunk)
                if remaining < 0:
                    raise AccessError("nacre agent output exceeded its byte limit")
                if keep:
                    output.extend(chunk)

    def collect(label, operation, *args):
        try:
            completed.put((label, operation(*args), None))
        except (OSError, AccessError) as error:
            completed.put((label, None, error))

    deadline = time.monotonic() + timeout
    results = {}
    try:
        for label, operation, args in (("job", write, ()), ("stdout", read, (process.stdout, True)),
                                       ("stderr", read, (process.stderr, False))):
            threading.Thread(target=collect, args=(label, operation, *args), daemon=True).start()
        for _ in range(3):
            try:
                label, result, error = completed.get(timeout=max(0, deadline - time.monotonic()))
            except queue.Empty:
                raise subprocess.TimeoutExpired(command, timeout) from None
            if error is not None:
                raise error
            results[label] = result
        return subprocess.CompletedProcess(command, process.wait(timeout=max(0, deadline - time.monotonic())),
                                           results["stdout"], b"")
    finally:
        if process.poll() is None:
            process.kill()
            process.wait()


@contextmanager
def request_ticket(journal, role, job):
    """Keep simultaneous retries from replacing an in-flight ticket."""
    if journal is None:
        yield None, False
        return
    import fcntl

    fingerprint = evidence.sha(role.encode() + b"\0" + evidence.request_body(job))
    marker = os.path.join(journal.root, fingerprint + ".open")
    os.makedirs(journal.root, mode=0o700, exist_ok=True)
    directory = os.open(journal.root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    descriptor = None
    try:
        fcntl.flock(directory, fcntl.LOCK_EX)
        prior = os.path.lexists(marker)
        ticket = journal.begin(role, job)
        if ticket is None:
            raise Unsendable("an earlier request has an unresolved outcome")
        # A finishing request can remove its marker between begin and open.
        try:
            descriptor = os.open(marker, os.O_RDONLY | os.O_NOFOLLOW)
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except (BlockingIOError, FileNotFoundError):
            raise Unsendable("an earlier request is still in flight") from None
        finally:
            fcntl.flock(directory, fcntl.LOCK_UN)
        yield ticket, prior
    finally:
        if descriptor is not None:
            os.close(descriptor)
        os.close(directory)


def capacity(error):
    """True when the node refused only because no place was free for the model."""
    text = str(error)
    return CAPACITY_TEXT in text or text.startswith(CAPACITY_CODE)


def policy(error):
    """True when the node refused the job by a job rule, not for capacity."""
    return POLICY_TEXT in str(error)


def too_large(error):
    """True when the node refused the request or its reply as too large."""
    return str(error).startswith(TOO_LARGE_CODE)


def effort_ok(value):
    return isinstance(value, str) and EFFORT.fullmatch(value) is not None


def retry_seconds(retry, rng):
    """The wait before identical retry RETRY (0 for the first) of a failed request."""
    base = min(MAX_RETRY_SECONDS, RETRY_SECONDS * (1 << min(retry, 4)))
    return min(MAX_RETRY_SECONDS, base + rng.uniform(0, base / 4))


def pause(seconds, sleep, stopped):
    """Sleep SECONDS in slices of at most PAUSE_SECONDS. False as soon as
    stopped() holds (a STOP file or a stop signal), True after the whole wait."""
    left = seconds
    while left > 0:
        if stopped():
            return False
        part = min(PAUSE_SECONDS, left)
        sleep(part)
        left -= part
    return not stopped()


class Selection:
    """The node's view of models.json and the steering choice in force."""

    def __init__(self, value):
        if not isinstance(value, dict):
            raise AccessError("the node gave no model selection")
        self.configured = value.get("configured") is True
        self.models = [m for m in value.get("models") or [] if isinstance(m, dict)]
        steering = value.get("steering")
        self.steering = steering if plans.steering_choice_ok(steering) else "auto"
        self.planners = tuple(m for m in value.get("planners") or [] if plans.model_id_ok(m))
        self.teachers = tuple(m for m in value.get("teachers") or [] if plans.model_id_ok(m))

    def order(self, role):
        return self.planners if role == "contributor" else self.teachers if role == "teacher" else ()

    def summary(self):
        if not self.configured:
            return "there is no models.json: the built-in model client is off and no model request is sent"
        return "steering %s; contributor %s; teacher %s" % (
            self.steering, ", ".join(self.planners) or "-", ", ".join(self.teachers) or "-")


def run_id(kind, name, model):
    """A node run for one model: a run is bound to the model of its first step."""
    digest = hashlib.sha256(model.encode()).hexdigest()[:16]
    return "%s-%s-%s" % (kind, name, digest)


class Client:
    def __init__(self, nacre, data, state_dir, timeout=600, runner=None, journal=None, env=None):
        self.nacre = nacre
        self.data = data
        self.state_dir = state_dir
        self.timeout = timeout
        self.runner = None if runner is subprocess.run else runner
        self.journal = journal
        self.env = env

    def stopped(self):
        return os.path.exists(os.path.join(self.state_dir, "STOP"))

    def stop_reason(self):
        """Why stopped() holds, for the log."""
        return "the STOP file is present"

    def _call(self, operation, job=None):
        command = [self.nacre, "--json", "agent", operation, "--data", self.data]
        payload = json.dumps(job, sort_keys=True, separators=(",", ":")).encode() if job is not None else b""
        if len(payload) > MAX_JOB_BYTES:
            raise Unsendable("the job is larger than the node reads (%d bytes); it is not sent" % MAX_JOB_BYTES)
        try:
            # The node runs in a session of its own: a signal to the loop's
            # process group (a stop at the terminal or by the scheduler) ends
            # dispatch, while the request in flight finishes and the node
            # records its outcome.
            options = {"env": self.env} if self.env is not None else {}
            options.update(input=payload, timeout=self.timeout + NODE_MARGIN_SECONDS, start_new_session=True)
            done = (bounded_run(command, **options) if self.runner is None
                    else self.runner(command, capture_output=True, **options))
        except subprocess.TimeoutExpired:
            raise AccessError("nacre agent %s did not answer in time" % operation) from None
        except OSError as error:
            raise AccessError("nacre could not be started: %s" % type(error).__name__) from None
        if len(done.stdout) > MAX_REPLY_BYTES or len(getattr(done, "stderr", None) or b"") > MAX_REPLY_BYTES:
            raise AccessError("nacre agent output exceeded its byte limit")
        try:
            reply = store.decode_json(done.stdout.decode("utf-8"))
        except ValueError:
            raise AccessError("nacre agent %s exited %d without a JSON reply" % (operation, done.returncode)) from None
        if not isinstance(reply, dict) or type(reply.get("ok")) is not bool:
            raise AccessError("nacre agent %s gave no JSON object" % operation)
        if reply.get("ok") is not True:
            error = reply.get("error")
            code = error.get("code") if isinstance(error, dict) else None
            if not isinstance(code, str) or not code or not isinstance(error.get("message"), str):
                raise AccessError("nacre agent %s gave a malformed refusal" % operation)
            message = " ".join(str(error.get(k) or "") for k in ("message", "hint")).strip()
            refusal = (CapacityRefusal if code == "limit-exceeded" or
                       (code == "unverified" and error["message"] == "Development capacity is unavailable.")
                       else AccessError)
            raise refusal("%s: %s" % (code, message[:600]))
        if "data" not in reply:
            raise AccessError("nacre agent %s gave an incomplete JSON reply" % operation)
        return reply.get("data")

    def selection(self):
        """The node's model list and steering choice; AccessError if the node refuses."""
        value = self._call("models")
        if isinstance(value, dict) and isinstance(value.get("text"), str):
            try:
                value = json.loads(value["text"])
            except ValueError:
                raise AccessError("the node gave no model selection") from None
        return Selection(value)

    def complete(self, role, model, run, step, messages, max_tokens=None, reasoning_effort=None):
        """One chat completion through the node. Returns {"content", "model", "request_id"}.

        ROLE is contributor (unattended planning) or teacher. RUN and STEP
        name the node run: a run holds one model, and STEP is the number of
        its earlier completed requests. REASONING_EFFORT, when given, is
        passed on as the service names it."""
        if role not in ROLES:
            raise AccessError("unknown role %r" % (role,))
        if self.stopped():
            raise Stopped("the STOP file is present; nothing is sent")
        chat = {"model": model, "stream": False, "messages": messages}
        if max_tokens is not None:
            if type(max_tokens) is not int or max_tokens < 1:
                raise AccessError("max_tokens must be a positive integer")
            chat["max_tokens"] = max_tokens
        if reasoning_effort is not None:
            if not effort_ok(reasoning_effort):
                raise AccessError("reasoning_effort must be one word of 1 to 32 letters, digits, - or _")
            chat["reasoning_effort"] = reasoning_effort
        job = {"run": run, "step": step, "mode": "batch", "timeout_seconds": self.timeout,
               "public_provenance": True, "chat": chat}
        with request_ticket(self.journal, role, job) as (ticket, prior):
            return self.complete_job(role, model, job, ticket, prior)

    def complete_job(self, role, model, job, ticket, prior):
        try:
            data = self._call(role, job)
        except (Unsendable, CapacityRefusal):
            if ticket and not prior:
                self.journal.close(ticket)
            raise
        text = data.get("text") if isinstance(data, dict) else None
        try:
            reply = json.loads(text)
        except (TypeError, ValueError):
            raise AccessError("the node gave no reply text") from None
        if not isinstance(reply, dict):
            raise AccessError("the node gave no reply object")
        choices = reply.get("choices")
        message = choices[0].get("message") if isinstance(choices, list) and choices and isinstance(
            choices[0], dict) else None
        content = message.get("content") if isinstance(message, dict) else None
        if reply.get("model") != model or not isinstance(content, str) or not content:
            raise AccessError("the node gave a reply without the requested model's text")
        ident = reply.get("id")
        if not isinstance(ident, str) or not plans.REQUEST_ID.fullmatch(ident):
            # The node recorded it, but a plan or a shard cannot carry it.
            if ticket:
                self.journal.close(ticket)
            raise Invalid("the reply's request ID cannot be recorded in a plan")
        result = {"content": content, "model": model, "request_id": ident}
        if ticket:
            result["evidence"] = self.journal.close(ticket, result)
        return result
