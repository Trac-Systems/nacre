"""The steering agent (runs next to the person's local node) and the
mirror between the training machine and the local node's data directory.

For each steering request the daemon writes, the agent asks the local node
which models plan unattended attempts under the steering choice in force
(`nacre agent models`), asks them in that order through the node's own
client for a plan and returns a JSON envelope:

    {"request": id, "plan": {...}, "search": {"query": str} | null,
     "propose": [{"name": dataset, "revision": commit}],
     "steering": {"model": id, "request_ids": [...], "choice": choice}}

The choice is read from the node again before every request and after every
reply: a reply from a model the choice no longer names is dropped. Without
models.json the node names no model, the agent answers nothing and the
daemon uses its own default plan after the wait; the mirror still runs.

The model sees the inspection, the attempt history and the attempt budget; it
answers with data only. Nothing in its reply is executed: the plan is
validated here and again by the daemon, the search query is the only
input to the one read-only search the daemon runs, and proposals enter the
registry as pending for the human.

The mirror copies status.json and history.jsonl from the training machine
into the local node's `contributor/`, merges sources.json both ways (a human
decision wins), sends control.json with the steering choice as the node
resolves it and plans to the machine and fetches its steering requests.
"""

import json
import os
import re
import shutil
import subprocess
import time

from . import chat, plan as plans, sources as registry, store

SYSTEM = """Choose a bounded data plan that improves held-out loss and passes the exact local check.
Use only the request’s "methods", approved source IDs, regions and bounds. Repeat choices that landed or passed
the gate and change choices that failed. At zero, select embed_tokens.weight, norm.weight and lm_head.weight
together. Answer with a single JSON object containing a plan. The plan may name method, regions, data (source
and positive weight), budget, hyper, seed and rationale. The service records provenance."""
METHOD_GUIDANCE = {
    "gradient": "Gradient trains selected tensors with AdamW. init_std defaults to 0.02 and must be in (0,1].",
    "grow": "Growth requires a nonempty structure list with the fields in the request's bounds. init_std defaults "
            "to 0.02 and must be in (0,1].",
    "weight-space": "Weight-space writes an analytic edit with exact quantized scoring. On a nonzero model, "
                    "offer all three starting tensors for safe continuation or lm_head.weight for a head fit. "
                    "Scales must be distinct.",
}
SEARCH_GUIDANCE = ("When enabled, search may contain one plain dataset query and propose may contain up to four "
                   "unmodified names and revisions from the supplied search results.")

# While the agent answers a request, the request is out of the outbox; a
# marker "answering-<id>.json" with the request's deadline stands beside it
# so a teacher run that yields to steering keeps waiting.
ANSWERING = "answering-"
MAX_INSPECTION = 24 << 10
MAX_HISTORY = 40
# A deployment's own steering instructions, appended to SYSTEM.
MAX_INSTRUCTIONS = 16 << 10
HISTORY_FIELDS = ("time", "method", "data", "plan_source", "exam_gain", "floor", "heldout_change", "submitted",
                  "why", "verdict", "gain", "outcome")


def extract_json(text):
    """The first complete JSON object in TEXT (code fences allowed)."""
    text = re.sub(r"^```(?:json)?\s*|\s*```$", "", text.strip())
    start = text.find("{")
    while start >= 0:
        depth, quoted, escape = 0, False, False
        for index in range(start, len(text)):
            char = text[index]
            if quoted:
                if escape:
                    escape = False
                elif char == "\\":
                    escape = True
                elif char == '"':
                    quoted = False
            elif char == '"':
                quoted = True
            elif char == "{":
                depth += 1
            elif char == "}":
                depth -= 1
                if depth == 0:
                    try:
                        value = json.loads(text[start:index + 1])
                    except ValueError:
                        break
                    if isinstance(value, dict):
                        return value
                    break
        start = text.find("{", start + 1)
    raise ValueError("no JSON object in the reply")


def prompt(request):
    inspection = request.get("inspection") or {}
    inspection = {key: inspection[key] for key in ("profile", "parameters", "zero_model", "near_zero",
                                                   "all_zero_tensors") if key in inspection}
    fields = ("method", "exam_gain", "floor", "heldout_change", "submitted", "verdict", "outcome")
    history = [{key: entry.get(key) for key in fields} for entry in (request.get("history") or [])[-MAX_HISTORY:]]
    methods = request.get("methods") or []
    search = request.get("search_allowed") is True
    view = {
        "budget": request.get("budget"), "methods": methods,
        "method_mix": request.get("method_mix"), "grow_blocked": request.get("grow_blocked"),
        "hyper_bounds": request.get("hyper_bounds"), "regions": request.get("regions"),
        "approved_sources": sorted(request.get("sources") or {}), "history": history, "model": inspection,
    }
    instructions = " ".join(METHOD_GUIDANCE[method] for method in methods if method in METHOD_GUIDANCE)
    if search:
        view["search_results"] = request.get("search_results")
        instructions += " " + SEARCH_GUIDANCE
    else:
        instructions += " Return only a plan. External search and proposals are disabled."
    return "%s\n\nRequest:\n%s" % (instructions, json.dumps(view, sort_keys=True))


def check_envelope(answer, request, assist_models=()):
    """Validate the model's answer against the request. Returns the envelope parts."""
    if not isinstance(answer, dict) or set(answer) - {"plan", "search", "propose"}:
        raise plans.PlanError("the answer may hold only plan, search and propose")
    budget = request.get("budget") or {}
    caps = dict(budget.get("caps") or {})
    if budget.get("memory_cap_gb"):
        caps["memory_gb"] = budget["memory_cap_gb"]
    try:
        methods = plans.check_methods(request.get("methods"))
    except plans.PlanError:
        if request.get("search_allowed") is False:
            raise plans.PlanError("the request did not list valid methods") from None
        methods = None
    plan_value = answer.get("plan")
    if isinstance(plan_value, dict) and "assist" in plan_value:
        raise plans.PlanError("the service supplies assist provenance")
    if request.get("search_allowed") is False and set(answer) != {"plan"}:
        raise plans.PlanError("this request allows a plan only")
    plan = plans.validate(plan_value, sources=request.get("sources") or {}, caps=caps,
                          regions=request.get("regions"), inspection=request.get("inspection"),
                          bounds=request.get("hyper_bounds"),
                          assist_models=(), methods=methods, grow_blocked=request.get("grow_blocked"),
                          zero_model=(request.get("inspection") or {}).get("zero_model") is True)
    search = answer.get("search")
    if search is not None:
        if not isinstance(search, dict) or set(search) != {"query"} or not registry.QUERY.match(
                str(search["query"])):
            raise plans.PlanError("search must be null or {\"query\": plain text}")
    propose = answer.get("propose") or []
    if not isinstance(propose, list) or len(propose) > 4:
        raise plans.PlanError("propose lists at most four datasets")
    for item in propose:
        if (not isinstance(item, dict) or set(item) != {"name", "revision"}
                or not registry.DATASET.match(str(item["name"])) or not registry.REVISION.match(str(item["revision"]))):
            raise plans.PlanError("each proposal is {\"name\": owner/dataset, \"revision\": 40-hex commit}")
    return plan, search, propose


def repair_messages(messages, content, error):
    return messages[:2] + [
        {"role": "assistant", "content": content[:8000]},
        {"role": "user", "content": "That answer was refused: %s. Answer again with one valid "
                                    "JSON object only." % str(error)[:500]}]


def read_instructions(path):
    """A deployment's steering instructions: UTF-8 text of at most MAX_INSTRUCTIONS bytes."""
    with open(path, "rb") as handle:
        raw = handle.read(MAX_INSTRUCTIONS + 1)
    if len(raw) > MAX_INSTRUCTIONS:
        raise ValueError("the steering instructions are longer than %d bytes" % MAX_INSTRUCTIONS)
    text = raw.decode("utf-8").strip()
    if not text:
        raise ValueError("the steering instructions file is empty")
    return text


def system_prompt(instructions=None):
    if not instructions:
        return SYSTEM
    return SYSTEM + "\n\nInstructions for this deployment (they never widen the request's bounds):\n" + instructions


# Saved progress of a repair turn is dropped after this long.
PROGRESS_SECONDS = 86400


def progress_ok(value):
    """A saved repair turn: the step to ask, its messages and the earlier request IDs."""
    return (isinstance(value, dict) and type(value.get("step")) is int and 0 < value["step"] < 2
            and isinstance(value.get("messages"), list)
            and all(isinstance(m, dict) and isinstance(m.get("content"), str) for m in value["messages"])
            and isinstance(value.get("request_ids"), list) and len(value["request_ids"]) == value["step"]
            and all(isinstance(i, str) and plans.REQUEST_ID.fullmatch(i) for i in value["request_ids"]))


class Steering:
    def __init__(self, client, max_tokens=None, log=None, clock=time.time, instructions=None,
                 reasoning_effort=None, progress_dir=None):
        self.client = client
        self.max_tokens = max_tokens
        self.log = log
        self.clock = clock
        self.system = system_prompt(instructions)
        # Passed on only when set, as the service names it.
        self.options = {"reasoning_effort": reasoning_effort} if reasoning_effort is not None else {}
        # True after an answer that failed only because no place was free.
        self.busy = False
        # A run whose later step was refused for capacity continues there at
        # the next poll: its messages and request IDs are kept by run, in
        # PROGRESS_DIR when given, so a restarted agent keeps them too.
        self.progress_dir = progress_dir
        self.progress = {}

    def saved(self, run):
        if self.progress_dir is None:
            value = self.progress.get(run)
        else:
            try:
                value = store.read_json(os.path.join(self.progress_dir, run + ".json"), None)
            except (OSError, ValueError):
                value = None
        return value if progress_ok(value) else None

    def keep(self, run, value):
        """Save VALUE as the progress of RUN, or drop it when VALUE is None."""
        if self.progress_dir is None:
            if value is None:
                self.progress.pop(run, None)
            else:
                self.progress[run] = value
            return
        path = os.path.join(self.progress_dir, run + ".json")
        if value is None:
            try:
                os.remove(path)
            except FileNotFoundError:
                pass
            return
        os.makedirs(self.progress_dir, mode=0o700, exist_ok=True)
        store.write_json(path, value)
        for name in os.listdir(self.progress_dir):
            other = os.path.join(self.progress_dir, name)
            try:
                if os.path.getmtime(other) < self.clock() - PROGRESS_SECONDS:
                    os.remove(other)
            except OSError:
                pass

    def selection(self):
        """The node's selection, or None when it cannot be read (logged)."""
        try:
            return self.client.selection()
        except chat.AccessError as error:
            self._log("steer-refused", kind=type(error).__name__, reason=str(error))
            return None

    def choice(self):
        """The steering choice in force, or None when the node cannot say."""
        selection = self.selection()
        return selection.steering if selection is not None else None

    def allowed(self, model):
        """Whether the steering choice in force names MODEL right now."""
        selection = self.selection()
        return selection is not None and model in selection.planners

    def answer(self, request):
        """The reply envelope for one unattended request, or None when no model could answer.

        Afterwards `busy` tells whether a model was refused only for capacity,
        so the request can be asked again later."""
        tried = []
        self.busy = False
        base = [{"role": "system", "content": self.system}, {"role": "user", "content": prompt(request)}]
        while True:
            selection = self.selection()
            if selection is None:
                return None
            if selection.steering == "off":
                return None
            candidates = [model for model in selection.planners if model not in tried]
            if not candidates:
                if not tried:
                    self._log("steer-none", choice=selection.steering,
                              reason="the node names no model to plan under this choice")
                return None
            model = candidates[0]
            tried.append(model)
            try:
                envelope = self._ask(request, model, base)
            except chat.Stopped as error:
                self._log("steer-stopped", model=model, reason=str(error))
                return None
            if envelope is not None:
                for other in tried:
                    self.keep(chat.run_id("steer", request["id"], other), None)
                envelope["steering"]["choice"] = selection.steering
                return envelope

    def _ask(self, request, model, base):
        # Each model starts from the original prompt, never another model's refused text.
        messages = list(base)
        request_ids, references = [], []
        run = chat.run_id("steer", request["id"], model)
        first = 0
        saved = self.saved(run)
        if saved is not None:
            # A repair turn refused for capacity at an earlier poll goes on at its step.
            first, messages, request_ids = saved["step"], list(saved["messages"]), list(saved["request_ids"])
            references = list(saved.get("evidence", []))
        for step in range(first, 2):
            if step and not self.allowed(model):
                self.keep(run, None)
                self._log("steer-switched", model=model, reason="the steering choice changed")
                return None
            try:
                reply = self.client.complete("contributor", model, run, step, messages,
                                             max_tokens=self.max_tokens, **self.options)
            except chat.Stopped:
                raise
            except chat.AccessError as error:
                busy = chat.capacity(error)
                self.busy = self.busy or busy
                self.keep(run, {"step": step, "messages": messages, "request_ids": request_ids, "evidence": references}
                          if busy and step else None)
                self._log("steer-refused", model=model, kind=type(error).__name__, reason=str(error))
                return None
            self.keep(run, None)
            if not self.allowed(model):
                # The person switched the choice while this model answered.
                self._log("steer-switched", model=model, reason="the reply came after the steering choice changed")
                return None
            if reply["request_id"] in request_ids:
                return None
            request_ids.append(reply["request_id"])
            if reply.get("evidence"):
                references.append(reply["evidence"])
            try:
                plan, search, propose = check_envelope(extract_json(reply["content"]), request, (model,))
            except (ValueError, plans.PlanError) as error:
                self._log("steer-invalid", model=model, reason=str(error)[:300])
                messages = repair_messages(messages, reply["content"], error)
                continue
            plan["assist"] = [{"model": model, "request_ids": list(request_ids)}]
            self._log("steer-plan", model=model, method=plan["method"], request_ids=request_ids)
            metadata = {"model": model, "request_ids": request_ids}
            if references:
                metadata["evidence"] = references
            return {"request": request["id"], "plan": plan, "search": search, "propose": propose,
                    "steering": metadata}
        return None

    def _log(self, event, **fields):
        if self.log:
            self.log.write(event, **fields)


# ---- mirror ------------------------------------------------------------

class LocalTransport:
    """The machine's files reached as a local directory (tests, one host)."""

    def __init__(self, root):
        self.root = root

    def pull(self, remote, local):
        source = os.path.join(self.root, remote)
        if not os.path.exists(source):
            return False
        with open(source, "rb") as handle:
            store.write_atomic(local, handle.read(), mode=0o600)
        return True

    def push(self, local, remote):
        with open(local, "rb") as handle:
            store.write_atomic(os.path.join(self.root, remote), handle.read(), mode=0o644)
        return True

    def listing(self, remote):
        try:
            return sorted(os.listdir(os.path.join(self.root, remote)))
        except FileNotFoundError:
            return []

    def same_file(self, local, remote):
        target = os.path.join(self.root, remote)
        return os.path.exists(target) and os.path.samefile(local, target)


class RsyncTransport:
    """The machine reached with rsync over ssh: TARGET is "host:/data-root"."""

    NAME = re.compile(r"^[A-Za-z0-9._/-]+$")

    def __init__(self, target, rsync=("rsync", "--timeout=60"), ssh="ssh -o BatchMode=yes"):
        self.target = target.rstrip("/")
        self.rsync = list(rsync) + ["-e", ssh]

    def _remote(self, relative):
        if not self.NAME.match(relative) or ".." in relative.split("/"):
            raise ValueError("bad remote path")
        return "%s/%s" % (self.target, relative)

    def pull(self, remote, local):
        os.makedirs(os.path.dirname(local), mode=0o700, exist_ok=True)
        done = subprocess.run(self.rsync + ["--", self._remote(remote), local], capture_output=True, timeout=120)
        return done.returncode == 0

    def push(self, local, remote):
        done = subprocess.run(self.rsync + ["--chmod=F644", "--", local, self._remote(remote)],
                              capture_output=True, timeout=120)
        return done.returncode == 0

    def listing(self, remote):
        done = subprocess.run(self.rsync + ["--list-only", "--", self._remote(remote) + "/"], capture_output=True,
                              timeout=120)
        names = []
        for line in done.stdout.decode(errors="replace").splitlines():
            name = line.split()[-1] if line.split() else ""
            if name and name != "." and self.NAME.match(name):
                names.append(name)
        return sorted(names)


class Mirror:
    """REMOTE_* names are relative to the machine's transport root."""

    def __init__(self, transport, contributor, exchange, remote_contributor="contributor",
                 remote_outbox="contributor-loop/steer/outbox", remote_inbox="contributor-loop/steer/inbox",
                 resolve=None):
        # RESOLVE gives the steering choice in force as the node resolves it,
        # or None when the node cannot say; the machine gets that choice.
        self.resolve = resolve
        self.transport = transport
        self.contributor = contributor
        self.exchange = exchange
        self.remote_contributor = remote_contributor
        self.remote_outbox = remote_outbox
        self.remote_inbox = remote_inbox
        for name in ("staging", "outbox", "inbox", "sent"):
            os.makedirs(os.path.join(exchange, name), mode=0o700, exist_ok=True)
        os.makedirs(contributor, mode=0o755, exist_ok=True)

    def staged(self, name):
        return os.path.join(self.exchange, "staging", name)

    def push_control(self, control):
        """The person's controls, with the steering choice the node has in force.

        A pinned model that models.json no longer lists with the contributor
        role reaches the machine as "auto", as the dashboard shows it. When
        the machine's file is this very file, it is left as the person wrote it."""
        remote = "%s/control.json" % self.remote_contributor
        same = getattr(self.transport, "same_file", None)
        if same is not None and same(control, remote):
            return True
        value = store.read_json(control, None)
        choice = self.resolve() if self.resolve is not None else None
        if not isinstance(value, dict) or choice is None:
            return self.transport.push(control, remote)
        store.write_json(self.staged("control.json"), dict(value, steering=choice))
        return self.transport.push(self.staged("control.json"), remote)

    def sync(self):
        report = {}
        for name in ("status.json", "history.jsonl", "sources.json"):
            report[name] = self.transport.pull("%s/%s" % (self.remote_contributor, name), self.staged(name))
        if report["status.json"]:
            status = store.read_json(self.staged("status.json"), {})
            store.write_json(os.path.join(self.contributor, "status.json"), status)
        if report["history.jsonl"]:
            history = os.path.join(self.contributor, "history.jsonl")
            shutil.copyfile(self.staged("history.jsonl"), history)
            os.chmod(history, store.PRIVATE)
        remote_sources = registry.load(os.path.join(self.exchange, "staging")) if report["sources.json"] else []

        def change(local_sources):
            merged = registry.merge(local_sources, remote_sources)
            return (merged if merged != [registry.local_entry(e) for e in local_sources] else None), merged
        try:
            merged = registry.update(self.contributor, change, by="mirror")
        except registry.LockBusy:
            merged = None
        if report["sources.json"] and merged is not None:
            public = [registry.public(entry) for entry in merged if "fetch_pin" not in entry]
            remote_public = [registry.public(entry) for entry in remote_sources if "fetch_pin" not in entry]
            if public != remote_public:
                # The destination merges this public snapshot under its registry lock.
                outgoing = self.staged("sources.outgoing.json")
                store.write_json(outgoing, {"version": registry.VERSION, "sources": public})
                report["sources-pushed"] = self.transport.push(outgoing,
                                                               "%s/sources.incoming.json" % self.remote_contributor)
        control = os.path.join(self.contributor, "control.json")
        if os.path.exists(control):
            report["control-pushed"] = self.push_control(control)
        fetched = []
        for name in self.transport.listing(self.remote_outbox):
            if name.startswith("request-") and name.endswith(".json"):
                local = os.path.join(self.exchange, "outbox", name)
                done = os.path.join(self.exchange, "sent", name)
                if not os.path.exists(local) and not os.path.exists(done):
                    if self.transport.pull("%s/%s" % (self.remote_outbox, name), local):
                        fetched.append(name)
        report["requests"] = fetched
        sent = []
        for name in sorted(os.listdir(os.path.join(self.exchange, "inbox"))):
            if name.startswith("plan-") and name.endswith(".json"):
                path = os.path.join(self.exchange, "inbox", name)
                if self.transport.push(path, "%s/%s" % (self.remote_inbox, name)):
                    os.replace(path, os.path.join(self.exchange, "sent", name))
                    sent.append(name)
        report["plans"] = sent
        return report


def current_control(mirror):
    """The person's latest control.json on this side, or None."""
    value = store.read_json(os.path.join(mirror.contributor, "control.json"), None)
    return value if isinstance(value, dict) else None


def serve_once(steering, mirror, clock=time.time, retry_seconds=30):
    """Mirror, answer every new request, mirror the plans back.

    The current controls, the node's steering choice and the deadline are
    checked again before the dispatch and before the reply is kept: a
    request made obsolete in the meantime is retired unanswered. A request
    no model could take only for capacity stays for a later poll while its
    deadline is more than RETRY_SECONDS away."""
    mirror.sync()
    answered = []
    outbox = os.path.join(mirror.exchange, "outbox")
    for name in sorted(os.listdir(outbox)):
        if not (name.startswith("request-") and name.endswith(".json")):
            continue
        path = os.path.join(outbox, name)
        request = store.read_json(path, None)
        marker = os.path.join(outbox, ANSWERING + name[len("request-"):])
        deadline = request.get("deadline") if isinstance(request, dict) else None
        store.write_json(marker, {"deadline": deadline if type(deadline) is int else 0})
        try:
            os.replace(path, os.path.join(mirror.exchange, "sent", name))
            if not isinstance(request, dict) or not isinstance(request.get("id"), str):
                continue
            if not re.fullmatch(r"c\d{6}-[0-9a-f]{12}", request["id"]):
                continue
            if request.get("deadline", 0) < clock() * 1000:
                continue
            control = current_control(mirror)
            if control is not None and control.get("run") is False:
                continue
            # The steering choice comes from the node, as the dashboard shows it.
            reply = steering.answer(request)
            control = current_control(mirror)
            if control is not None and control.get("run") is False:
                continue
            if request.get("deadline", 0) < clock() * 1000:
                continue
            if reply is not None:
                store.write_json(os.path.join(mirror.exchange, "inbox", "plan-%s.json" % request["id"]), reply)
                answered.append(request["id"])
            elif getattr(steering, "busy", False) and request.get("deadline", 0) > (clock() + retry_seconds) * 1000:
                os.replace(os.path.join(mirror.exchange, "sent", name), path)
        finally:
            try:
                os.remove(marker)
            except FileNotFoundError:
                pass
    if answered:
        mirror.sync()
    return answered
