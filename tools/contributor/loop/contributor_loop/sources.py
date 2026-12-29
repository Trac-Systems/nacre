"""Data sources: the human-approved registry in `contributor/sources.json`
and the one read-only dataset search the daemon runs for the steering agent.

The loop adds entries only as "pending" and never changes a status. Only the
human approves or rejects a source (dashboard, or `loop.py sources decide`
at a terminal). Training uses approved entries only. The shipped starter set
enters as pending too, so the human approves every source once.

The search is a single fixed endpoint (the Hugging Face Hub dataset search),
called with a query string only. Results are cut down to name, revision,
license, size and card URL. A proposed source is accepted as pending only
if it came from an earlier search result, and its license is read from the
source's own card at the pinned revision, never from the model.
"""

import json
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


def path(contributor):
    return "%s/sources.json" % contributor


def load(contributor):
    data = store.read_json(path(contributor), None)
    if not isinstance(data, dict) or not isinstance(data.get("sources"), list):
        return []
    return [entry for entry in data["sources"] if isinstance(entry, dict) and isinstance(entry.get("id"), str)]


def save(contributor, entries):
    store.write_json(path(contributor), {"version": VERSION, "sources": entries}, mode=0o644)


def public(entry):
    """The contract fields of an entry, in contract order."""
    return {field: entry.get(field) for field in FIELDS}


def approved(entries):
    return {entry["id"]: entry for entry in entries if entry.get("status") == "approved"
            and entry.get("decided_by") == "human"}


def add_pending(contributor, new_entries):
    """Add entries whose IDs are absent, as pending. Never touches existing ones.

    Re-reads the file right before the write so a decision the dashboard made
    meanwhile is kept.
    """
    current = load(contributor)
    known = {entry["id"] for entry in current}
    added = []
    for entry in new_entries:
        if entry["id"] in known:
            continue
        entry = public({**entry, "status": "pending", "decided_by": None, "decided_at": None})
        current.append(entry)
        known.add(entry["id"])
        added.append(entry["id"])
    if added:
        save(contributor, current)
    return added


def decide(contributor, source, status, clock=time.time):
    """A human decision. The caller proves the human (see loop.py)."""
    if status not in ("approved", "rejected"):
        raise SourceError("a decision is approved or rejected")
    current = load(contributor)
    for entry in current:
        if entry["id"] == source:
            entry["status"] = status
            entry["decided_by"] = "human"
            entry["decided_at"] = int(clock() * 1000)
            save(contributor, current)
            return entry
    raise SourceError("no source %r" % source)


def merge(local, remote):
    """Union of two registries for the mirror. For each ID the later human
    decision wins; an entry no human decided stays pending."""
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
            return item.get("decided_at") if item.get("decided_by") == "human" and isinstance(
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
