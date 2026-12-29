"""Data sources: the human-approved registry in `contributor/sources.json`
and the one read-only dataset search the daemon runs for the steering agent.

The loop adds entries as "pending" and never changes a status. Only the
human approves or rejects a source (dashboard, or `loop.py sources decide`
at a terminal), either one at a time or once for many through a standing
source policy: `contributor/source-policy.json`, which only the person
writes, lists accepted license identifiers (and optionally origins and a
size limit). A new entry that matches it enters approved, recorded as
decided by "policy"; every other entry waits as pending. Without the file
every source waits. Training uses approved entries only.

The search is a single fixed endpoint (the Hugging Face Hub dataset search),
called with a query string only. Results are cut down to name, revision,
license, size and card URL. A proposed source is accepted as pending only
if it came from an earlier search result, and its license is read from the
source's own card at the pinned revision, never from the model.
"""

import json
import os
import re
import time
import urllib.parse
import urllib.request

from . import store

VERSION = 1
STATUSES = ("pending", "approved", "rejected")
ORIGINS = ("proposed-by-agent", "added-by-human", "starter")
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


class SourceError(ValueError):
    pass


class LockBusy(SourceError):
    """Another writer held sources.json.lock too long: skip and retry next poll."""


LOCK_RETRY_SECONDS = 0.05
LOCK_WAIT_SECONDS = 5.0
LOCK_STALE_SECONDS = 30.0


def path(contributor):
    return "%s/sources.json" % contributor


def incoming_path(contributor):
    return "%s/sources.incoming.json" % contributor


def _read_lock(lock):
    """The lock's bytes and modification time, or None if it is gone.
    A lock not owned by this account, or writable by others, is refused."""
    try:
        fd = os.open(lock, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    except FileNotFoundError:
        return None
    try:
        info = os.fstat(fd)
        if info.st_uid != os.getuid() or info.st_mode & 0o022:
            raise SourceError("sources.json.lock has another owner or is writable by others; refused")
        data = b""
        while True:
            chunk = os.read(fd, 4096)
            if not chunk:
                break
            data += chunk
        return data, info.st_mtime
    finally:
        os.close(fd)


def _remove_lock(lock, expected):
    """Remove LOCK only if its bytes are still EXPECTED."""
    seen = _read_lock(lock)
    if seen is not None and seen[0] == expected:
        try:
            os.remove(lock)
        except FileNotFoundError:
            pass


def _take_lock(contributor, by, clock, sleep):
    """Create sources.json.lock exclusively; returns (path, bytes written)."""
    lock = path(contributor) + ".lock"
    end = clock() + LOCK_WAIT_SECONDS
    removed_stale = False
    while True:
        content = json.dumps({"pid": os.getpid(), "at": int(clock() * 1000), "by": by}).encode()
        try:
            fd = os.open(lock, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
        except FileExistsError:
            seen = _read_lock(lock)
            if seen is None:
                continue
            # Staleness comes from the file's modification time.
            if not removed_stale and clock() - seen[1] > LOCK_STALE_SECONDS:
                removed_stale = True
                _remove_lock(lock, seen[0])
                continue
            if clock() >= end:
                raise LockBusy("sources.json is locked by another writer")
            sleep(LOCK_RETRY_SECONDS)
            continue
        try:
            os.write(fd, content)
        finally:
            os.close(fd)
        return lock, content


def update(contributor, change, by="loop", clock=time.time, sleep=time.sleep):
    """Read-modify-write sources.json under the shared writer lock
    (sources.json.lock, created exclusively). CHANGE gets the current entries
    and returns (entries to save or None, result)."""
    lock, content = _take_lock(contributor, by, clock, sleep)
    try:
        entries, result = change(load(contributor))
        if entries is not None:
            save(contributor, entries)
        return result
    finally:
        _remove_lock(lock, content)


def load(contributor):
    data = store.read_json(path(contributor), None)
    if not isinstance(data, dict) or not isinstance(data.get("sources"), list):
        return []
    return [entry for entry in data["sources"] if isinstance(entry, dict) and isinstance(entry.get("id"), str)]


def save(contributor, entries):
    store.write_json(path(contributor), {"version": VERSION, "sources": entries}, mode=0o644)


POLICY_ORIGINS = ("starter", "proposed-by-agent")


def policy_path(contributor):
    return "%s/source-policy.json" % contributor


def load_policy(contributor):
    """The person's standing source policy, or None (ask for every source).
    A malformed file approves nothing."""
    data = store.read_json(policy_path(contributor), None)
    if not isinstance(data, dict) or data.get("version") != 1:
        return None
    licenses = data.get("licenses")
    if not isinstance(licenses, list) or not licenses or not all(
            isinstance(item, str) and 0 < len(item) <= 64 for item in licenses):
        return None
    origins = data.get("origins", list(POLICY_ORIGINS))
    if not isinstance(origins, list) or not set(origins) <= set(POLICY_ORIGINS):
        return None
    max_bytes = data.get("max_bytes")
    if max_bytes is not None and (not isinstance(max_bytes, int) or isinstance(max_bytes, bool)
                                  or max_bytes <= 0):
        return None
    return {"licenses": {item.lower() for item in licenses}, "origins": set(origins), "max_bytes": max_bytes}


def policy_matches(policy, entry):
    """Whether the standing policy approves this exact entry: an accepted
    license identifier, an allowed origin, a pinned revision and, with a size
    limit, a known size within it."""
    if policy is None:
        return False
    license_value = entry.get("license")
    size = entry.get("size_bytes")
    return (isinstance(license_value, str) and license_value.lower() in policy["licenses"]
            and entry.get("origin") in policy["origins"]
            and isinstance(entry.get("revision"), str) and bool(entry["revision"])
            and (policy["max_bytes"] is None or (isinstance(size, int) and 0 <= size <= policy["max_bytes"])))


def public(entry):
    """The contract fields of an entry, in contract order."""
    return {field: entry.get(field) for field in FIELDS}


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
    policy = load_policy(contributor)

    def change(current):
        known = {entry["id"] for entry in current}
        added = []
        for entry in new_entries:
            if entry["id"] in known:
                continue
            if policy_matches(policy, entry):
                decision = {"status": "approved", "decided_by": "policy", "decided_at": int(clock() * 1000)}
            else:
                decision = {"status": "pending", "decided_by": None, "decided_at": None}
            entry = public({**entry, **decision})
            current.append(entry)
            known.add(entry["id"])
            added.append(entry["id"])
        return (current if added else None), added
    return update(contributor, change)


def decide(contributor, source, status, clock=time.time):
    """A human decision. The caller proves the human (see loop.py)."""
    if status not in ("approved", "rejected"):
        raise SourceError("a decision is approved or rejected")

    def change(current):
        for entry in current:
            if entry["id"] == source:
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
        return (merged if merged != [public(e) for e in current] else None), True
    update(contributor, change)
    os.remove(taken)
    return True


def merge(local, remote):
    """Union of two registries for the mirror. For each ID the later human
    or policy decision wins; an entry nobody decided stays pending."""
    merged = {}
    order = []
    for entry in list(remote) + list(local):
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
    return [public(merged[ident]) for ident in order]


def starter_entries(manifest):
    entries = []
    for item in manifest.get("sources", []):
        entries.append(public({
            "id": item["id"], "name": item["name"], "url": item["url"], "revision": item["revision"],
            "license": item["license"], "license_evidence_url": item["license_evidence_url"],
            "size_bytes": item.get("size_bytes"), "origin": "starter",
            "provenance_note": item.get("provenance_note", ""),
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
