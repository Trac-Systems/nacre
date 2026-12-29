"""The one trusted client for OpenMayhem chat completions.

It enforces the development access rules in code:

* one destination, fixed here: POST https://api.openmayhem.ai/v1/chat/completions;
  no redirects, no proxies (environment proxies are ignored), no relay or
  proxy fields, no fallback models;
* the role allowlists: four contributor models, two teacher models;
  Flash-Next only for an explicitly interactive request; DeepSeek teacher
  work only when the whole request can finish inside 00:00-06:00 UTC;
  teacher work and Kitani only on fresh reported spare capacity;
* every rule, the stop file, park and suspension are checked again under
  the route lock right before each send, and the lock is held through the
  check of the reply's model;
* at most two requests in flight across the whole project and one per model
  route, held as file locks that a crashed process releases; a request whose
  outcome is unknown keeps its route and slot reserved for its time bound;
* immediate admission (X-Mayhem-Max-Wait-Ms: 0); on 429/503 honor
  Retry-After (stored per model, checked before every send) or back off with
  jitter from 5 s to 2 min, park the model for 10 min after three failures,
  and park Flash-Next on its first busy reply;
* the same idempotency key and payload for every retry of one logical
  request (the key includes the payload digest); an unknown billing outcome
  is never replayed;
* fail closed (suspend the model) when the reply names another model;
* the daily caps per role ($4 contributor, $1 teacher) including holds:
  every request reserves its worst-case cost first, outstanding holds count
  on every UTC day, and a charge lands on the day it settles;
* a STOP file in the state directory stops every send and interrupts
  retry waits;
* keys read at runtime from the owner-only file of the role, trimmed, sent
  only in the Authorization header to the endpoint over verified TLS, never
  logged; environment proxies and redirects are never followed.
"""

import datetime
import fcntl
import hashlib
import json
import os
import random
import re
import ssl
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
# Default key file locations; a deployment sets its own with the "key_files" config entry.
KEY_FILES = {
    "contributor": os.path.expanduser("~/.config/nacre-contributor/openmayhem-contributor.key"),
    "teacher": os.path.expanduser("~/.config/nacre-contributor/openmayhem-teacher.key"),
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
KEY_TEXT = re.compile(r"^[\x21-\x7e]{1,4096}$")
DEEPSEEK_WINDOW_END = 6 * 3600
# An unresolved request may still be generating: its route and slot stay
# reserved for at least the request timeout, longer for long outputs.
UNRESOLVED_TOKENS_PER_SECOND = 20.0


class AccessError(RuntimeError):
    """A rule refused the request before anything was sent."""


class Busy(RuntimeError):
    """No slot, the model is parked, or the route refused admission."""


class Unresolved(RuntimeError):
    """The request may have been billed; it is not replayed."""


class Mismatch(RuntimeError):
    """The reply named another model; the model is suspended."""


class Stopped(AccessError):
    """The STOP file is present: nothing is sent."""


class InFlight(Unresolved):
    """The transport failed after the send; the provider may still be generating."""


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        raise AccessError("the endpoint redirected; refused")


def utc_day(clock):
    return datetime.datetime.fromtimestamp(clock(), datetime.timezone.utc).strftime("%Y-%m-%d")


def estimate_tokens(messages):
    # A conservative estimate: one token per 3 bytes of JSON.
    return len(json.dumps(messages).encode()) // 3 + 64


def cost(model, input_tokens, output_tokens):
    fresh, out = MODELS[model]["price"]
    return (input_tokens * fresh + output_tokens * out) / 1e6


class Slot:
    """A held file lock; released on close or process exit."""

    def __init__(self, handles, index=None):
        self.handles = handles
        self.index = index

    def close(self):
        for handle in self.handles:
            try:
                fcntl.flock(handle, fcntl.LOCK_UN)
            finally:
                handle.close()
        self.handles = []


class Client:
    def __init__(self, state_dir, clock=time.time, sleep=time.sleep, key_files=None, _endpoint_for_tests=None,
                 capacity_file=None, random_source=random.random, timeout=600, wait_step=1.0):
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
        self.wait_step = wait_step
        os.makedirs(os.path.join(state_dir, "locks"), mode=0o700, exist_ok=True)
        # Verified TLS with hostname checks, no proxy (environment proxies are
        # ignored, not followed) and no redirect.
        self.tls = ssl.create_default_context()
        assert self.tls.verify_mode == ssl.CERT_REQUIRED and self.tls.check_hostname
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect(),
                                                  urllib.request.HTTPSHandler(context=self.tls))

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

    def _totals(self, ledger, role):
        """(spent on the current UTC day, outstanding holds placed on any day)."""
        today = ledger.get(utc_day(self.clock), {})
        spent = today.get(role, {}).get("spent", 0.0) if isinstance(today, dict) else 0.0
        held = 0.0
        for day in ledger.values():
            if isinstance(day, dict):
                held += sum((day.get(role) or {}).get("holds", {}).values())
        return spent, held

    def spend_today(self):
        ledger = self.ledger()
        result = {}
        for role in ("contributor", "teacher"):
            spent, held = self._totals(ledger, role)
            result["%s_usd" % role] = round(spent + held, 6)
        result["caps_usd"] = [DAILY_CAP["contributor"], DAILY_CAP["teacher"]]
        return result

    def stopped(self):
        return os.path.exists(self._path("STOP"))

    # ---- rules ----

    def allowed(self, role, model, interactive=False):
        if role not in DAILY_CAP:
            raise AccessError("unknown role %r" % role)
        if model not in MODELS or role not in MODELS[model]["roles"]:
            raise AccessError("model %r is not approved for the %s role" % (model, role))
        if model == FLASH and not interactive:
            raise AccessError("Flash-Next serves explicitly interactive requests only")
        if role == "teacher" and model == DEEPSEEK:
            # Half-open window: the request must be able to finish before 06:00 UTC.
            second = int(self.clock()) % 86400
            if not second + self.timeout < DEEPSEEK_WINDOW_END:
                raise AccessError("DeepSeek teacher work runs only 00:00-06:00 UTC and must finish inside it")
        if (role == "teacher" or model == KITANI) and not self.spare(model):
            raise AccessError("%s %s work needs fresh reported spare capacity" % (model, role))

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
        return max(entry.get("parked_until", 0), entry.get("retry_at", 0)) <= self.clock()

    def _check_open(self, model):
        """The stop file, suspension, park and the provider's retry deadline."""
        if self.stopped():
            raise Stopped("the STOP file is present; nothing is sent")
        if not self.available(model):
            raise Busy("%s is parked, suspended or waiting for its retry time" % model)

    def _note_failure(self, model, park_now=False, retry_after=None):
        """Count a failure; returns (parked, retry_at)."""
        def change(value):
            entry = value.setdefault(model, {})
            now = self.clock()
            entry["failures"] = entry.get("failures", 0) + 1
            parked = park_now or entry["failures"] >= FAILURES_BEFORE_PARK
            if parked:
                entry["parked_until"] = max(entry.get("parked_until", 0), now + PARK_SECONDS)
                entry["failures"] = 0
            if retry_after is not None:
                entry["retry_at"] = max(entry.get("retry_at", 0), now + retry_after)
            return parked, max(entry.get("parked_until", 0), entry.get("retry_at", 0))
        return self._update("models.json", change)

    def _note_success(self, model):
        def change(value):
            value.setdefault(model, {})["failures"] = 0
        self._update("models.json", change)

    def _suspend(self, model, reason):
        def change(value):
            value.setdefault(model, {})["suspended"] = reason
        self._update("models.json", change)

    def unresolved(self):
        """Requests with an unknown outcome that still hold a route and a slot: {slot: entry}."""
        now = self.clock()
        return {index: entry for index, entry in store.read_json(self._path("inflight.json"), {}).items()
                if isinstance(entry, dict) and entry.get("until", 0) > now}

    def _keep_unresolved(self, slot, model, max_tokens):
        until = self.clock() + max(self.timeout, max_tokens / UNRESOLVED_TOKENS_PER_SECOND)

        def change(value):
            now = self.clock()
            for index in [i for i, e in value.items() if not isinstance(e, dict) or e.get("until", 0) <= now]:
                del value[index]
            value[str(slot.index)] = {"model": model, "until": until}
        self._update("inflight.json", change)

    def _acquire(self, model):
        """One of the two project slots and the model's route, or Busy."""
        name = hashlib.sha256(model.encode()).hexdigest()[:16]
        route = open(self._path("locks/model-%s.lock" % name), "a+")
        try:
            fcntl.flock(route, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            route.close()
            raise Busy("the %s route already has a request in flight" % model)
        pending = self.unresolved()
        if any(entry.get("model") == model for entry in pending.values()):
            Slot([route]).close()
            raise Busy("an unresolved %s request may still be running" % model)
        for index in range(PROJECT_SLOTS):
            if str(index) in pending:
                continue
            handle = open(self._path("locks/slot-%d.lock" % index), "a+")
            try:
                fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                handle.close()
                continue
            return Slot([route, handle], index)
        Slot([route]).close()
        raise Busy("two requests are already in flight in the project")

    def _reserve(self, role, amount, key):
        day = utc_day(self.clock)

        def change(value):
            spent, held = self._totals(value, role)
            if spent + held + amount > DAILY_CAP[role] + 1e-12:
                return False
            entry = value.setdefault(day, {}).setdefault(role, {"spent": 0.0, "held": 0.0, "holds": {}})
            entry["holds"][key] = amount
            entry["held"] = sum(entry["holds"].values())
            return True
        if not self._update("ledger.json", change):
            raise AccessError("the %s daily cap of $%.2f would be exceeded" % (role, DAILY_CAP[role]))
        return day

    def _holding(self, role, day, key):
        return key in ((self.ledger().get(day) or {}).get(role) or {}).get("holds", {})

    def _settle(self, role, day, key, charge):
        """Replace the hold KEY placed on DAY with CHARGE (None keeps the hold as spent).
        The charge lands on the UTC day of settlement."""
        def change(value):
            entry = value.setdefault(day, {}).setdefault(role, {"spent": 0.0, "held": 0.0, "holds": {}})
            held = entry["holds"].pop(key, 0.0)
            entry["held"] = sum(entry["holds"].values())
            today = value.setdefault(utc_day(self.clock), {}).setdefault(
                role, {"spent": 0.0, "held": 0.0, "holds": {}})
            today["spent"] += held if charge is None else charge
        self._update("ledger.json", change)

    def _key(self, role):
        path = self.key_files.get(role)
        if not path or not os.path.exists(path):
            raise AccessError("the %s key file is missing; the job stays disabled" % role)
        if not store.owner_only(path):
            raise AccessError("the %s key file must be readable by its owner only" % role)
        with open(path) as handle:
            key = handle.read().strip()
        # Printable ASCII only: a header error would otherwise quote the value.
        if not KEY_TEXT.match(key):
            raise AccessError("the %s key file is empty or malformed" % role)
        return key

    def _wait(self, seconds):
        """Sleep SECONDS in steps; the STOP file interrupts the wait."""
        end = self.clock() + seconds
        while True:
            if self.stopped():
                raise Stopped("the STOP file appeared during a retry wait")
            left = end - self.clock()
            if left <= 0:
                return
            self.sleep(min(left, self.wait_step))

    # ---- the call ----

    def complete(self, role, model, messages, max_tokens=2048, effort=None, seed=None, logical=None,
                 interactive=False):
        """One logical chat completion. Returns {"content", "model", "request_ids", "cost", "usage"}.

        INTERACTIVE is true only for a request a person is waiting on."""
        self.allowed(role, model, interactive)
        self._check_open(model)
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
        digest = hashlib.sha256(payload).hexdigest()
        # Only an identical payload reuses a key: the logical name alone could
        # cover a changed model or prompt.
        idempotency = "%s-%s" % (logical, digest[:32]) if logical else digest
        reserve = cost(model, estimate_tokens(messages), max_tokens)
        key = self._key(role)
        delay = BACKOFF_FIRST
        attempt = 0
        while True:
            day = self._reserve(role, reserve, idempotency)
            try:
                slot = self._acquire(model)
            except Busy:
                # Nothing was sent: release the hold.
                self._settle(role, day, idempotency, 0.0)
                raise
            sent = False
            try:
                # Under the route lock, right before the send: every rule again.
                self.allowed(role, model, interactive)
                self._check_open(model)
                sent = True
                status, headers, raw = self._send(payload, key, idempotency)
                if status == 200:
                    # The lock is held until the reply's model is checked.
                    return self._accept(role, day, idempotency, model, headers, raw, reserve)
                busy = status in (429, 503)
                self._settle(role, day, idempotency,
                             0.0 if busy or status in (400, 401, 403, 404, 422) else None)
                provider_wait = self._retry_after(headers) if busy else None
                parked, retry_at = self._note_failure(model, park_now=busy and model == FLASH,
                                                      retry_after=provider_wait)
            except InFlight:
                self._settle(role, day, idempotency, None)
                self._keep_unresolved(slot, model, max_tokens)
                raise
            except Unresolved:
                self._settle(role, day, idempotency, None)
                raise
            finally:
                if self._holding(role, day, idempotency):
                    # An exception between reservation and settlement: a sent
                    # request keeps its hold as spent.
                    self._settle(role, day, idempotency, None if sent else 0.0)
                slot.close()
            if not busy:
                raise Busy("%s answered HTTP %d" % (model, status))
            attempt += 1
            if parked or attempt >= FAILURES_BEFORE_PARK:
                raise Busy("%s refused admission (%d)" % (model, status))
            if provider_wait is None:
                # Only the locally generated backoff is capped.
                wait = min(BACKOFF_MAX, delay) * (0.5 + self.random())
                delay = min(BACKOFF_MAX, delay * 2)
            else:
                wait = provider_wait
            wait = max(wait, retry_at - self.clock())
            if wait > PARK_SECONDS:
                raise Busy("%s asked to wait %.0f s; deferred" % (model, wait))
            self._wait(wait)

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
            raise InFlight("transport failure: %s" % type(error).__name__) from None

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
