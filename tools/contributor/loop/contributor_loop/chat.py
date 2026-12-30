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
import re
import subprocess

from . import plan as plans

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


class AccessError(RuntimeError):
    """The node refused the request or could not be asked; nothing was answered."""


class Stopped(AccessError):
    """The STOP file is present: nothing is sent."""


class Invalid(AccessError):
    """The node accepted a reply the loop cannot record (no request ID it can keep)."""


class Unsendable(AccessError):
    """The job is larger than the node reads: it is not sent."""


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
    def __init__(self, nacre, data, state_dir, timeout=600, runner=subprocess.run):
        self.nacre = nacre
        self.data = data
        self.state_dir = state_dir
        self.timeout = timeout
        self.runner = runner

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
            done = self.runner(command, input=payload, capture_output=True,
                               timeout=self.timeout + NODE_MARGIN_SECONDS, start_new_session=True)
        except subprocess.TimeoutExpired:
            raise AccessError("nacre agent %s did not answer in time" % operation) from None
        except OSError as error:
            raise AccessError("nacre could not be started: %s" % type(error).__name__) from None
        text = done.stdout[:MAX_REPLY_BYTES].decode("utf-8", errors="replace").strip()
        try:
            reply = json.loads(text.splitlines()[-1] if text else "")
        except (ValueError, IndexError):
            raise AccessError("nacre agent %s exited %d without a JSON reply" % (operation, done.returncode)) from None
        if not isinstance(reply, dict):
            raise AccessError("nacre agent %s gave no JSON object" % operation)
        if reply.get("ok") is not True:
            error = reply.get("error") if isinstance(reply.get("error"), dict) else {}
            message = " ".join(str(error.get(k) or "") for k in ("message", "hint")).strip()
            raise AccessError("%s: %s" % (error.get("code", "error"), message[:600]))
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
        data = self._call(role, job)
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
            raise Invalid("the reply's request ID cannot be recorded in a plan")
        return {"content": content, "model": model, "request_id": ident}
