"""The one trusted client for OpenMayhem chat completions.

It enforces the development access rules in code:

* one destination, fixed here: POST https://api.openmayhem.ai/v1/chat/completions;
  no redirects, no proxies (environment proxies are ignored), no relay or
  proxy fields, no fallback models;
* the role allowlists: four contributor models, two teacher models, with the
  DeepSeek teacher window 00:00-06:00 UTC and Rororova teacher work only on
  fresh reported spare capacity;
* at most two requests in flight across the whole project and one per model
  route, held as file locks that a crashed process releases;
* immediate admission (X-Mayhem-Max-Wait-Ms: 0); on 429/503 honor
  Retry-After or back off with jitter from 5 s to 2 min, park the model for
  10 min after three failures, and park Flash-Next on its first busy reply;
* the same idempotency key and payload for every retry of one logical
  request; an unknown billing outcome is never replayed;
* fail closed (suspend the model) when the reply names another model;
* the daily caps per role ($4 contributor, $1 teacher) including holds:
  every request reserves its worst-case cost first;
* keys read at runtime from the owner-only file of the role, trimmed, sent
  only in the Authorization header to the endpoint, never logged.
"""

import datetime
import fcntl
import hashlib
import json
import os
import random
import re
import time
import urllib.error
import urllib.request

from . import store

ENDPOINT = "https://api.openmayhem.ai/v1/chat/completions"

DEEPSEEK = "deepseek-ai/deepseek-v4.1-flash-1214"
FLASH = "qwen/qwen3.8-flash-next"
KITANI = "kitaniai/qwen4-35b-a3b-uncensored"
RORO = "rororova/qwen4-35b-a3b-uncensored"

# model: reasoning_effort values, default, roles, USD per million (fresh input, output)
MODELS = {
    DEEPSEEK: {"efforts": ("off", "low", "high", "max"), "effort": "low", "roles": ("contributor", "teacher"),
               "price": (0.024, 0.030)},
    FLASH: {"efforts": ("low", "medium", "xhigh"), "effort": "low", "roles": ("contributor",),
            "price": (0.035276, 0.119057)},
    KITANI: {"efforts": ("off", "low", "high", "xhigh"), "effort": "off", "roles": ("contributor",),
             "price": (0.064004, 0.448031)},
    RORO: {"efforts": ("off", "low", "high", "xhigh"), "effort": "off", "roles": ("contributor", "teacher"),
           "price": (0.050, 0.350)},
}
# The contributor preference: Flash-Next (interactive, one at a time), then
# DeepSeek, then Rororova, then Kitani when free.
CONTRIBUTOR_ORDER = (FLASH, DEEPSEEK, RORO, KITANI)
TEACHER_ORDER = (DEEPSEEK, RORO)
DAILY_CAP = {"contributor": 4.0, "teacher": 1.0}
KEY_FILES = {
    "contributor": "/Applications/MAMP/htdocs/operationmayhem/.mayhem-local/secrets/nacre/openmayhem-api-key",
    "teacher": "/Applications/MAMP/htdocs/operationmayhem/.mayhem-local/secrets/nacre/openmayhem-api-key-teacher",
}
PROJECT_SLOTS = 2
PARK_SECONDS = 600
FAILURES_BEFORE_PARK = 3
BACKOFF_FIRST = 5.0
BACKOFF_MAX = 120.0
CAPACITY_FRESH_SECONDS = 600
MAX_TOKENS_LIMIT = 262144
BODY_FIELDS = ("model", "messages", "max_tokens", "reasoning_effort", "seed")
REQUEST_ID = re.compile(r"^[A-Za-z0-9_.:-]{1,128}$")


class AccessError(RuntimeError):
    """A rule refused the request before anything was sent."""


class Busy(RuntimeError):
    """No slot, the model is parked, or the route refused admission."""


class Unresolved(RuntimeError):
    """The request may have been billed; it is not replayed."""


class Mismatch(RuntimeError):
    """The reply named another model; the model is suspended."""


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        raise AccessError("the endpoint redirected; refused")


def utc_day(clock):
    return datetime.datetime.fromtimestamp(clock(), datetime.timezone.utc).strftime("%Y-%m-%d")


def utc_hour(clock):
    return datetime.datetime.fromtimestamp(clock(), datetime.timezone.utc).hour


def estimate_tokens(messages):
    # A conservative estimate: one token per 3 bytes of JSON.
    return len(json.dumps(messages).encode()) // 3 + 64


def cost(model, input_tokens, output_tokens):
    fresh, out = MODELS[model]["price"]
    return (input_tokens * fresh + output_tokens * out) / 1e6


class Slot:
    """A held file lock; released on close or process exit."""

    def __init__(self, handles):
        self.handles = handles

    def close(self):
        for handle in self.handles:
            try:
                fcntl.flock(handle, fcntl.LOCK_UN)
            finally:
                handle.close()
        self.handles = []


class Client:
    def __init__(self, state_dir, clock=time.time, sleep=time.sleep, key_files=None, _endpoint_for_tests=None,
                 capacity_file=None, random_source=random.random, timeout=600):
        if _endpoint_for_tests is not None and not re.match(
                r"^http://127\.0\.0\.1:\d+/v1/chat/completions$", _endpoint_for_tests):
            raise AccessError("only a loopback test endpoint may replace the fixed endpoint")
        self.endpoint = _endpoint_for_tests or ENDPOINT
        self.state_dir = state_dir
        self.clock = clock
        self.sleep = sleep
        self.key_files = dict(key_files or KEY_FILES)
        self.capacity_file = capacity_file
        self.random = random_source
        self.timeout = timeout
        os.makedirs(os.path.join(state_dir, "locks"), mode=0o700, exist_ok=True)
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())

    # ---- shared files ----

    def _path(self, name):
        return os.path.join(self.state_dir, name)

    def _locked(self, name):
        handle = open(self._path("locks/%s.lock" % name), "a+")
        fcntl.flock(handle, fcntl.LOCK_EX)
        return handle

    def _update(self, name, change):
        """Read-modify-write one shared JSON file under its lock."""
        handle = self._locked(name)
        try:
            value = store.read_json(self._path(name), {})
            result = change(value)
            store.write_json(self._path(name), value)
            return result
        finally:
            fcntl.flock(handle, fcntl.LOCK_UN)
            handle.close()

    def models_state(self):
        return store.read_json(self._path("models.json"), {})

    def ledger(self):
        return store.read_json(self._path("ledger.json"), {})

    def spend_today(self):
        day = self.ledger().get(utc_day(self.clock), {})
        return {"contributor_usd": round(day.get("contributor", {}).get("spent", 0.0)
                                         + day.get("contributor", {}).get("held", 0.0), 6),
                "teacher_usd": round(day.get("teacher", {}).get("spent", 0.0)
                                     + day.get("teacher", {}).get("held", 0.0), 6),
                "caps_usd": [DAILY_CAP["contributor"], DAILY_CAP["teacher"]]}

    # ---- rules ----

    def allowed(self, role, model):
        if role not in DAILY_CAP:
            raise AccessError("unknown role %r" % role)
        if model not in MODELS or role not in MODELS[model]["roles"]:
            raise AccessError("model %r is not approved for the %s role" % (model, role))
        if role == "teacher" and model == DEEPSEEK and not 0 <= utc_hour(self.clock) < 6:
            raise AccessError("DeepSeek teacher work runs only 00:00-06:00 UTC")
        if role == "teacher" and model == RORO and not self.spare(RORO):
            raise AccessError("Rororova teacher work needs fresh reported spare capacity")

    def spare(self, model):
        if not self.capacity_file:
            return False
        report = store.read_json(self.capacity_file, {}) or {}
        entry = report.get(model) if isinstance(report, dict) else None
        if not isinstance(entry, dict) or entry.get("spare") is not True:
            return False
        checked = entry.get("checked_at")
        return isinstance(checked, (int, float)) and 0 <= self.clock() - checked <= CAPACITY_FRESH_SECONDS

    def available(self, model):
        entry = self.models_state().get(model, {})
        if entry.get("suspended"):
            return False
        return entry.get("parked_until", 0) <= self.clock()

    def _note_failure(self, model, park_now=False):
        def change(value):
            entry = value.setdefault(model, {})
            entry["failures"] = entry.get("failures", 0) + 1
            if park_now or entry["failures"] >= FAILURES_BEFORE_PARK:
                entry["parked_until"] = self.clock() + PARK_SECONDS
                entry["failures"] = 0
            return entry
        return self._update("models.json", change)

    def _note_success(self, model):
        def change(value):
            value.setdefault(model, {})["failures"] = 0
        self._update("models.json", change)

    def _suspend(self, model, reason):
        def change(value):
            value.setdefault(model, {})["suspended"] = reason
        self._update("models.json", change)

    def _acquire(self, model):
        """One of the two project slots and the model's route, or Busy."""
        name = hashlib.sha256(model.encode()).hexdigest()[:16]
        route = open(self._path("locks/model-%s.lock" % name), "a+")
        try:
            fcntl.flock(route, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            route.close()
            raise Busy("the %s route already has a request in flight" % model)
        for index in range(PROJECT_SLOTS):
            handle = open(self._path("locks/slot-%d.lock" % index), "a+")
            try:
                fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                handle.close()
                continue
            return Slot([route, handle])
        Slot([route]).close()
        raise Busy("two requests are already in flight in the project")

    def _reserve(self, role, amount, key):
        day = utc_day(self.clock)

        def change(value):
            entry = value.setdefault(day, {}).setdefault(role, {"spent": 0.0, "held": 0.0, "holds": {}})
            if entry["spent"] + entry["held"] + amount > DAILY_CAP[role] + 1e-12:
                return False
            entry["held"] += amount
            entry["holds"][key] = amount
            return True
        if not self._update("ledger.json", change):
            raise AccessError("the %s daily cap of $%.2f would be exceeded" % (role, DAILY_CAP[role]))
        return day

    def _settle(self, role, day, key, charge):
        """Replace the hold KEY with CHARGE (None keeps the hold as spent)."""
        def change(value):
            entry = value.setdefault(day, {}).setdefault(role, {"spent": 0.0, "held": 0.0, "holds": {}})
            held = entry["holds"].pop(key, 0.0)
            entry["held"] = max(0.0, entry["held"] - held)
            entry["spent"] += held if charge is None else charge
        self._update("ledger.json", change)

    def _key(self, role):
        path = self.key_files.get(role)
        if not path or not os.path.exists(path):
            raise AccessError("the %s key file is missing; the job stays disabled" % role)
        if not store.owner_only(path):
            raise AccessError("the %s key file must be readable by its owner only" % role)
        with open(path) as handle:
            key = handle.read().strip()
        if not key or any(c.isspace() for c in key):
            raise AccessError("the %s key file is empty or malformed" % role)
        return key

    # ---- the call ----

    def complete(self, role, model, messages, max_tokens=2048, effort=None, seed=None, logical=None):
        """One logical chat completion. Returns {"content", "model", "request_ids", "cost", "usage"}."""
        self.allowed(role, model)
        if not self.available(model):
            raise Busy("%s is parked or suspended" % model)
        if not isinstance(max_tokens, int) or not 1 <= max_tokens <= MAX_TOKENS_LIMIT:
            raise AccessError("max_tokens out of range")
        effort = effort or MODELS[model]["effort"]
        if effort not in MODELS[model]["efforts"]:
            raise AccessError("reasoning_effort %r is not offered by %s" % (effort, model))
        body = {"model": model, "messages": messages, "max_tokens": max_tokens, "reasoning_effort": effort}
        if seed is not None:
            if not isinstance(seed, int) or not 0 <= seed <= 4294967295:
                raise AccessError("seed out of range")
            body["seed"] = seed
        assert set(body) <= set(BODY_FIELDS)
        payload = json.dumps(body, sort_keys=True, separators=(",", ":")).encode()
        idempotency = logical or hashlib.sha256(payload).hexdigest()
        reserve = cost(model, estimate_tokens(messages), max_tokens)
        key = self._key(role)
        day = self._reserve(role, reserve, idempotency)
        settled = False
        try:
            delay = BACKOFF_FIRST
            for attempt in range(FAILURES_BEFORE_PARK):
                try:
                    slot = self._acquire(model)
                except Busy:
                    # Nothing was sent: release the hold.
                    self._settle(role, day, idempotency, 0.0)
                    settled = True
                    raise
                try:
                    reply = self._send(payload, key, idempotency)
                finally:
                    slot.close()
                status, headers, raw = reply
                if status in (429, 503):
                    busy_park = model == FLASH
                    self._note_failure(model, park_now=busy_park)
                    self._settle(role, day, idempotency, 0.0)
                    settled = True
                    if busy_park or attempt == FAILURES_BEFORE_PARK - 1:
                        raise Busy("%s refused admission (%d)" % (model, status))
                    wait = self._retry_after(headers)
                    if wait is None:
                        wait = min(BACKOFF_MAX, delay) * (0.5 + self.random())
                        delay = min(BACKOFF_MAX, delay * 2)
                    self.sleep(min(BACKOFF_MAX, wait))
                    day = self._reserve(role, reserve, idempotency)
                    settled = False
                    continue
                if status != 200:
                    self._note_failure(model)
                    self._settle(role, day, idempotency, 0.0 if status in (400, 401, 403, 404, 422) else None)
                    settled = True
                    raise Busy("%s answered HTTP %d" % (model, status))
                return self._accept(role, day, idempotency, model, headers, raw, reserve)
        except Unresolved:
            self._settle(role, day, idempotency, None)
            settled = True
            raise
        finally:
            if not settled and day:
                # An exception between reservation and settlement keeps the hold as spent.
                ledger = self.ledger().get(day, {}).get(role, {})
                if idempotency in ledger.get("holds", {}):
                    self._settle(role, day, idempotency, None)

    def _send(self, payload, key, idempotency):
        request = urllib.request.Request(self.endpoint, data=payload, method="POST", headers={
            "Authorization": "Bearer " + key,
            "Content-Type": "application/json",
            "Accept": "application/json",
            "X-Mayhem-Max-Wait-Ms": "0",
            "Idempotency-Key": idempotency,
            "User-Agent": "nacre-contributor-loop/1",
        })
        try:
            with self.opener.open(request, timeout=self.timeout) as reply:
                return reply.status, dict(reply.headers.items()), reply.read(8 << 20)
        except urllib.error.HTTPError as error:
            try:
                if error.code in (429, 503) or 400 <= error.code < 500:
                    return error.code, dict(error.headers.items()), b""
                raise Unresolved("HTTP %d with an unknown billing outcome" % error.code)
            finally:
                error.close()
        except AccessError:
            raise
        except (urllib.error.URLError, OSError) as error:
            # The request may have reached the model: do not replay it.
            raise Unresolved("transport failure: %s" % type(error).__name__)

    @staticmethod
    def _retry_after(headers):
        for name, value in headers.items():
            if name.lower() == "retry-after":
                try:
                    return max(0.0, float(value))
                except ValueError:
                    return None
        return None

    def _accept(self, role, day, idempotency, model, headers, raw, reserve):
        try:
            reply = json.loads(raw)
        except ValueError:
            raise Unresolved("the reply was not JSON")
        answered = reply.get("model")
        if answered != model:
            self._suspend(model, "reply named %r" % (answered,))
            self._settle(role, day, idempotency, None)
            raise Mismatch("requested %s, reply named %r; suspended" % (model, answered))
        usage = reply.get("usage") or {}
        tokens_in = usage.get("prompt_tokens")
        tokens_out = usage.get("completion_tokens")
        charge = (cost(model, tokens_in, tokens_out) if isinstance(tokens_in, int) and isinstance(tokens_out, int)
                  else None)
        self._settle(role, day, idempotency, charge)
        self._note_success(model)
        request_ids = []
        for name, value in headers.items():
            if name.lower() in ("x-request-id", "x-mayhem-request-id") and REQUEST_ID.match(value or ""):
                request_ids.append(value)
        if isinstance(reply.get("id"), str) and REQUEST_ID.match(reply["id"]) and reply["id"] not in request_ids:
            request_ids.append(reply["id"])
        choices = reply.get("choices") or []
        if not choices:
            raise Busy("the reply had no choices")
        choice = choices[0]
        if choice.get("finish_reason") == "length":
            raise Busy("the reply was cut at max_tokens (finish_reason=length)")
        content = (choice.get("message") or {}).get("content")
        if not isinstance(content, str):
            raise Busy("the reply had no text")
        return {"content": content, "model": answered, "request_ids": request_ids,
                "cost": charge if charge is not None else reserve, "usage": usage}
