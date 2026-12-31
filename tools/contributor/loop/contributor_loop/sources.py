"""Data sources: the human-approved registry in `contributor/sources.json`
and the one read-only dataset search the daemon runs for the steering agent.

The loop adds entries as "pending" and never changes a decision. Only the
human approves or rejects a source (dashboard, or `loop.py sources decide`
at a terminal), either one at a time or once for many through a standing
source policy: `contributor/source-policy.json`, which only the person
writes, lists accepted license identifiers (and optionally origins and a
size limit). A new entry that matches it enters approved, recorded as
decided by "policy"; every other entry waits as pending. Without the file
every source waits. Training uses approved entries only.

Teacher text (origin "teacher") is pinned by the SHA-256 of its data.jsonl
and approved by a policy only when the policy lists the "teacher" origin
itself: a policy that names no origins keeps its default ones. A pending
teacher entry nobody decided, also one an earlier version wrote without
its pin, is offered to the policy again (`reconsider_teacher`).

The search is a single fixed endpoint (the Hugging Face Hub dataset search),
called with a query string only. Results are cut down to name, revision,
license, size and card URL. A proposed source is accepted as pending only
if it came from an earlier search result, and its license is read from the
source's own card at the pinned revision, never from the model.
"""

import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
import time
import urllib.parse
import urllib.request

from . import store

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "data"))
from fetch_pins import inventory as fetch_inventory
from registry_lock import LockBusy, SourceError, registry_lock

VERSION = 1
STATUSES = ("pending", "approved", "rejected")
ORIGINS = ("proposed-by-agent", "added-by-human", "starter", "teacher")
FIELDS = ("id", "name", "url", "revision", "license", "license_evidence_url", "size_bytes", "origin",
          "provenance_note", "status", "decided_by", "decided_at")
SOURCE_ID = re.compile(r"^[a-z0-9][a-z0-9._-]{0,95}$")
DATASET = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,95}/[A-Za-z0-9][A-Za-z0-9._-]{0,95}$")
REVISION = re.compile(r"^[0-9a-f]{40}$")
QUERY = re.compile(r"^[\w .,+/:-]{1,100}$")

SEARCH_ENDPOINT = "https://huggingface.co/api/datasets"
CARD_HOST = "https://huggingface.co"
SEARCH_LIMIT = 10
SEARCH_BYTES = 1 << 20
CARD_BYTES = 256 << 10

# Licenses that allow training and redistributing the derived weights.
# Anything else is still recorded, but `license_ok` is false so the human
# sees it before deciding.
OPEN_LICENSES = {
    "apache-2.0", "mit", "bsd-2-clause", "bsd-3-clause", "isc", "cc0-1.0", "cc-by-4.0", "cc-by-3.0",
    "cc-by-sa-4.0", "cc-by-sa-3.0", "odc-by", "odbl", "pddl", "unlicense", "public-domain", "psf-2.0",
    "zlib", "bsl-1.0", "mpl-2.0", "gfdl", "cdla-permissive-2.0", "cdla-permissive-1.0",
}


MAX_ROWS = 1000
MAX_REGISTRY_BYTES = 2 << 20
TEACHER_REVISION = re.compile(r"[0-9a-f]{64}")


class RegistryFull(SourceError):
    pass


def path(contributor):
    return "%s/sources.json" % contributor


def incoming_path(contributor):
    return "%s/sources.incoming.json" % contributor


def update(contributor, change, by="loop", clock=time.time, sleep=time.sleep, *, wait=True):
    """Read-modify-write sources.json under the shared writer lock."""
    with registry_lock(path(contributor) + ".lock", by, clock=clock, sleep=sleep, wait=wait):
        entries, result = change(load(contributor))
        if entries is not None:
            save(contributor, entries)
        return result


def load(contributor):
    data = store.read_json(path(contributor), None)
    if not isinstance(data, dict) or not isinstance(data.get("sources"), list):
        return []
    return [entry for entry in data["sources"] if isinstance(entry, dict) and isinstance(entry.get("id"), str)]


def save(contributor, entries):
    encoded = registry_bytes(entries)
    if len(entries) > MAX_ROWS or len(encoded) > MAX_REGISTRY_BYTES:
        raise RegistryFull("the source registry is full")
    # The node reads and writes the registry only as an owner-only file.
    store.write_atomic(path(contributor), encoded, mode=store.PRIVATE)


def registry_bytes(entries):
    return (json.dumps({"version": VERSION, "sources": entries}, indent=1, sort_keys=True) + "\n").encode()


def room(contributor, sample):
    entries = load(contributor)
    return (len(entries) < MAX_ROWS
            and len(registry_bytes([*entries, sample])) <= MAX_REGISTRY_BYTES)


POLICY_ORIGINS = ("starter", "proposed-by-agent", "teacher")
# A policy that names no origins: teacher text needs its explicit opt-in.
DEFAULT_POLICY_ORIGINS = ("starter", "proposed-by-agent")


def policy_path(contributor):
    return "%s/source-policy.json" % contributor


def load_policy(contributor):
    """The person's standing source policy, or None (ask for every source).
    A malformed file approves nothing."""
    try:
        fd = os.open(policy_path(contributor), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as handle:
            info = os.fstat(handle.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                    or info.st_nlink != 1 or info.st_mode & 0o022 or not 0 < info.st_size <= MAX_REGISTRY_BYTES):
                return None
            data = store.decode_json(handle.read(MAX_REGISTRY_BYTES + 1))
    except (OSError, ValueError):
        return None
    if (not isinstance(data, dict) or type(data.get("version")) is not int or data["version"] != 1
            or set(data) - {"version", "licenses", "origins", "max_bytes"}):
        return None
    licenses = data.get("licenses")
    if not isinstance(licenses, list) or not licenses or not all(
            isinstance(item, str) and bool(item.strip()) and 0 < len(item) <= 64 for item in licenses):
        return None
    origins = data.get("origins", list(DEFAULT_POLICY_ORIGINS))
    if not isinstance(origins, list) or not all(isinstance(item, str) and item in POLICY_ORIGINS for item in origins):
        return None
    max_bytes = data.get("max_bytes")
    if "max_bytes" in data and (type(max_bytes) is not int or max_bytes <= 0):
        return None
    return {"licenses": {item.casefold() for item in licenses}, "origins": set(origins), "max_bytes": max_bytes}


def policy_matches(policy, entry):
    """Whether the standing policy approves this exact entry: an accepted
    license identifier, an allowed origin, a pinned revision and, with a size
    limit, a known size within it."""
    if policy is None:
        return False
    license_value = entry.get("license")
    size = entry.get("size_bytes")
    revision = entry.get("revision")
    origin = entry.get("origin")
    if not isinstance(origin, str):
        return False
    if origin == "teacher" and (
            not isinstance(revision, str) or not TEACHER_REVISION.fullmatch(revision)
            or type(size) is not int or size <= 0):
        return False
    if "fetch_pin" in entry:
        try:
            _, size = fetch_inventory(entry)
        except ValueError:
            return False
    return (isinstance(license_value, str) and license_value.casefold() in policy["licenses"]
            and origin in policy["origins"]
            and isinstance(entry.get("revision"), str) and bool(entry["revision"])
            and (policy["max_bytes"] is None or (type(size) is int and 0 <= size <= policy["max_bytes"])))


def public(entry):
    """The contract fields of an entry, in contract order."""
    return {field: entry.get(field) for field in FIELDS}


def local_entry(entry):
    result = public(entry)
    if "fetch_pin" in entry:
        result["fetch_pin"] = entry["fetch_pin"]
    return result


def approved(entries):
    return {entry["id"]: entry for entry in entries if entry.get("status") == "approved"
            and entry.get("decided_by") in ("human", "policy")}


def add_pending(contributor, new_entries, clock=time.time):
    """Add entries whose IDs are absent: approved when the person's standing
    source policy matches them, otherwise pending. Never touches existing
    ones, so an approved pin is reused unchanged.

    Re-reads the file right before the write so a decision the dashboard made
    meanwhile is kept.
    """
    def change(current):
        policy = load_policy(contributor)
        known = {entry["id"] for entry in current}
        added = []
        for entry in new_entries:
            if entry["id"] in known or entry.get("origin") == "teacher":
                continue
            if "fetch_pin" in entry:
                fetch_inventory(entry)
            if policy_matches(policy, entry):
                decision = {"status": "approved", "decided_by": "policy", "decided_at": int(clock() * 1000)}
            else:
                decision = {"status": "pending", "decided_by": None, "decided_at": None}
            entry = local_entry({**entry, **decision})
            current.append(entry)
            known.add(entry["id"])
            added.append(entry["id"])
        return (current if added else None), added
    return update(contributor, change)


def file_pin(path):
    """(SHA-256 hex, size in bytes) of the file at PATH, from one read."""
    digest, size = hashlib.sha256(), 0
    with open(path, "rb") as handle:
        while True:
            chunk = handle.read(1 << 20)
            if not chunk:
                break
            digest.update(chunk)
            size += len(chunk)
    return digest.hexdigest(), size


def undecided(entry):
    return entry.get("status") == "pending" and entry.get("decided_by") is None and entry.get("decided_at") is None


def register_teacher(contributor, shards, clock=time.time, *, insert=True, wait=True):
    """Publish verified shards and reconsider undecided entries under one lock."""
    def change(current):
        policy = load_policy(contributor)
        positions = {entry["id"]: index for index, entry in enumerate(current)}
        changed = {}
        length = len(registry_bytes(current))
        for ident, (pin, still_current) in shards.items():
            idx = positions.get(ident)
            entry = current[idx] if idx is not None else None
            if entry is None and not insert:
                continue
            if entry is not None:
                if not undecided(entry) or entry.get("url") != pin["url"] or entry.get("license") != pin["license"]:
                    continue
                earlier = (entry.get("origin") == "added-by-human" and entry.get("revision") is None
                           and entry["license"] == "teacher-output")
                if not earlier and not teacher_match(entry, pin):
                    continue
            if not still_current():
                continue
            rewritten = public({**(entry or pin), "origin": "teacher", "revision": pin["revision"],
                                "size_bytes": pin["size_bytes"], "status": "pending",
                                "provenance_note": pin["provenance_note"]})
            if policy_matches(policy, rewritten):
                rewritten.update(status="approved", decided_by="policy", decided_at=int(clock() * 1000))
            if entry == rewritten:
                continue
            if entry is None and current:
                delta = len(registry_bytes([{}, rewritten])) - len(registry_bytes([{}]))
            else:
                delta = len(registry_bytes([rewritten])) - len(registry_bytes([entry] if entry else []))
            if length + delta > MAX_REGISTRY_BYTES or (entry is None and len(current) >= MAX_ROWS):
                continue
            if idx is None:
                current.append(rewritten)
            else:
                current[idx] = rewritten
            length += delta
            changed[ident] = rewritten["status"]
        return (current if changed else None), changed
    return update(contributor, change, wait=wait)


def teacher_match(entry, pin):
    return all(entry.get(key) == pin.get(key) for key in ("id", "url", "origin", "revision", "license", "size_bytes"))


def decide(contributor, source, status, clock=time.time):
    """A human decision. The caller proves the human (see loop.py)."""
    if status not in ("approved", "rejected"):
        raise SourceError("a decision is approved or rejected")

    def change(current):
        for entry in current:
            if entry["id"] == source:
                if status == "approved" and "fetch_pin" in entry:
                    fetch_inventory(entry)
                entry["status"] = status
                entry["decided_by"] = "human"
                # Always later than the decision it replaces, even with clock skew.
                old = entry.get("decided_at")
                now = int(clock() * 1000)
                entry["decided_at"] = max(now, old + 1) if isinstance(old, int) and not isinstance(old, bool) else now
                return current, entry
        return None, None
    entry = update(contributor, change)
    if entry is None:
        raise SourceError("no source %r" % source)
    return entry


def take_incoming(contributor):
    """Merge a registry the mirror sent (sources.incoming.json) into
    sources.json under the lock; the later human decision wins per ID.
    Returns True when an incoming file was merged."""
    incoming = incoming_path(contributor)
    taken = incoming + ".taken"
    if not os.path.exists(taken):
        try:
            os.replace(incoming, taken)
        except FileNotFoundError:
            return False
    data = store.read_json(taken, None)
    entries = [e for e in data["sources"] if isinstance(e, dict) and isinstance(e.get("id"), str)] if (
        isinstance(data, dict) and isinstance(data.get("sources"), list)) else []

    def change(current):
        merged = merge(current, entries)
        return (merged if merged != [local_entry(e) for e in current] else None), True
    try:
        update(contributor, change)
    except RegistryFull:
        os.remove(taken)
        raise
    os.remove(taken)
    return True


def merge(local, remote):
    """Union of two registries for the mirror. For each ID the later human
    or policy decision wins; an entry nobody decided stays pending."""
    local_by_id = {entry["id"]: entry for entry in local if isinstance(entry.get("id"), str)}
    accepted = []
    for entry in remote:
        original = local_by_id.get(entry.get("id"))
        if accept_mirror(original, entry):
            entry = public(entry)
            if original and "fetch_pin" in original:
                entry["fetch_pin"] = original["fetch_pin"]
            accepted.append(entry)
    merged = {}
    order = []
    for entry in accepted + list(local):
        ident = entry.get("id")
        if not isinstance(ident, str):
            continue
        if ident not in merged:
            merged[ident] = entry
            order.append(ident)
            continue
        old = merged[ident]
        def stamp(item):
            return item.get("decided_at") if item.get("decided_by") in ("human", "policy") and isinstance(
                item.get("decided_at"), int) else -1
        if stamp(entry) > stamp(old):
            merged[ident] = entry
    return [local_entry(merged[ident]) for ident in order]


def accept_mirror(local, remote):
    if "fetch_pin" in remote:
        return False
    if local and "fetch_pin" in local:
        return (remote.get("decided_by") == "human" and remote.get("status") == "rejected"
                and all(remote.get(field) == local.get(field) for field in
                        ("origin", "url", "revision", "license", "license_evidence_url", "size_bytes")))
    if local and local.get("origin") == "teacher":
        return (teacher_match(local, remote) and remote.get("provenance_note") == local.get("provenance_note")
                and remote.get("decided_by") == "human"
                and (remote.get("status") == "rejected" or local.get("status") != "rejected"))
    return remote.get("origin") != "teacher" and not (
        local and local.get("url") == "local:%s" % local["id"])


def starter_entries(manifest):
    entries = []
    for item in manifest.get("sources", []):
        pin = {"fetch_pin": item["fetch_pin"]} if "fetch_pin" in item else {}
        entries.append(local_entry({
            "id": item["id"], "name": item["name"], "url": item["url"], "revision": item["revision"],
            "license": item["license"], "license_evidence_url": item["license_evidence_url"],
            "size_bytes": item.get("size_bytes"), "origin": "starter",
            "provenance_note": item.get("provenance_note", ""),
            **pin,
        }))
    return entries


def dataset_id(name):
    return "hf-" + re.sub(r"[^a-z0-9._-]+", "-", name.lower()).strip("-")[:93]


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        raise SourceError("the search endpoint redirected; refused")


def _opener():
    return urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())


def _get(url, limit, opener, timeout=30):
    request = urllib.request.Request(url, headers={"User-Agent": "nacre-contributor-loop/1",
                                                   "Accept": "application/json, text/plain"})
    with opener.open(request, timeout=timeout) as reply:
        body = reply.read(limit + 1)
    if len(body) > limit:
        raise SourceError("reply over %d bytes" % limit)
    return body


class Search:
    """The single read-only dataset search. ENDPOINT and CARD_HOST are fixed;
    tests pass a loopback base through `_base_for_tests`."""

    def __init__(self, _base_for_tests=None, opener=None):
        if _base_for_tests is not None and not re.match(r"^http://127\.0\.0\.1:\d+$", _base_for_tests):
            raise SourceError("only a loopback test base may replace the endpoint")
        self.search_url = (_base_for_tests + "/api/datasets") if _base_for_tests else SEARCH_ENDPOINT
        self.card_host = _base_for_tests or CARD_HOST
        self.opener = opener or _opener()

    def search(self, query):
        if not isinstance(query, str) or not QUERY.match(query):
            raise SourceError("a search is one plain query of at most 100 characters")
        url = "%s?%s" % (self.search_url, urllib.parse.urlencode(
            {"search": query, "limit": SEARCH_LIMIT, "full": "true"}))
        items = json.loads(_get(url, SEARCH_BYTES, self.opener))
        if not isinstance(items, list):
            raise SourceError("unexpected search reply")
        results = []
        for item in items[:SEARCH_LIMIT]:
            name = item.get("id") if isinstance(item, dict) else None
            revision = item.get("sha") if isinstance(item, dict) else None
            if not (isinstance(name, str) and DATASET.match(name) and isinstance(revision, str)
                    and REVISION.match(revision)):
                continue
            tags = [t for t in item.get("tags", []) if isinstance(t, str)]
            license_tag = next((t.split(":", 1)[1] for t in tags if t.startswith("license:")), None)
            size = None
            card = item.get("cardData") if isinstance(item.get("cardData"), dict) else {}
            info = card.get("dataset_info")
            if isinstance(info, dict) and isinstance(info.get("dataset_size"), int):
                size = info["dataset_size"]
            results.append({
                "name": name, "revision": revision,
                "license": license_tag if isinstance(license_tag, str) and len(license_tag) <= 64 else None,
                "size_bytes": size,
                "card_url": "%s/datasets/%s/blob/%s/README.md" % (CARD_HOST, name, revision),
            })
        return results

    def card_license(self, name, revision):
        """The license the source's own card declares at REVISION."""
        if not DATASET.match(name) or not REVISION.match(revision):
            raise SourceError("bad dataset name or revision")
        url = "%s/datasets/%s/raw/%s/README.md" % (self.card_host, name, revision)
        text = _get(url, CARD_BYTES, self.opener).decode("utf-8", "replace")
        return card_license(text), "%s/datasets/%s/blob/%s/README.md" % (CARD_HOST, name, revision)


def card_license(text):
    """The `license:` value in a dataset card's YAML front matter."""
    if not text.startswith("---"):
        return None
    end = text.find("\n---", 3)
    header = text[3:end if end > 0 else len(text)]
    lines = header.splitlines()
    for index, line in enumerate(lines):
        match = re.match(r"^license:\s*(.*)$", line)
        if not match:
            continue
        value = match.group(1).strip().strip("'\"")
        if value:
            return value.lower()[:64]
        # A YAML list: take the first item.
        for following in lines[index + 1:]:
            item = re.match(r"^\s*-\s*(\S+)", following)
            if item:
                return item.group(1).strip("'\"").lower()[:64]
            if following and not following.startswith(" "):
                break
    return None


def proposal_entry(search, proposal, results):
    """Check one model proposal against the latest results and the card."""
    if not isinstance(proposal, dict) or set(proposal) != {"name", "revision"}:
        raise SourceError('a proposal is {"name": dataset, "revision": commit}')
    match = next((r for r in results if r["name"] == proposal["name"]
                  and r["revision"] == proposal["revision"]), None)
    if match is None:
        raise SourceError("proposal %r is not in the latest search results" % proposal.get("name"))
    license_value, evidence = search.card_license(match["name"], match["revision"])
    if license_value is None:
        raise SourceError("the card of %s names no license" % match["name"])
    note = "Found by the steering agent's dataset search; license read from the card at this revision."
    if license_value not in OPEN_LICENSES:
        note += " The license %r is not on the loop's open list: check it allows training and " \
                "redistributing derived weights." % license_value
    return {
        "id": dataset_id(match["name"]), "name": match["name"],
        "url": "%s/datasets/%s/tree/%s" % (CARD_HOST, match["name"], match["revision"]),
        "revision": match["revision"], "license": license_value, "license_evidence_url": evidence,
        "size_bytes": match["size_bytes"], "origin": "proposed-by-agent", "provenance_note": note,
    }
