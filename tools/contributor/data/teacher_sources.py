"""Approved teacher sources and immutable registration pins.

After checking independent node evidence, registration publishes a private
teacher-pins/<id>.json in the approved contributor directory. The pin
carries version, source, revision, size_bytes, license and provenance_sha256.
The public source registry keeps its existing fields.
"""

from contextlib import contextmanager
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import stat

from export_catalog import checked_directory, is_hash, read_regular, unique_fields
from registry_lock import registry_lock

SOURCE_ID = re.compile(r"[a-z0-9][a-z0-9._-]{0,95}")
REQUEST_ID = re.compile(r"[A-Za-z0-9_.:-]{1,128}")
MODEL_ID = re.compile(r"[A-Za-z0-9/_.-]{1,128}")
MAX_REGISTRY = 2 << 20
MAX_SHARD = 8 << 20


def parse_json(raw):
    return json.loads(raw.decode("utf-8"), object_pairs_hook=unique_fields)


def read_policy(path):
    try:
        value = parse_json(read_regular(path, MAX_REGISTRY, owned=True))
    except (OSError, ValueError):
        return None
    if (not isinstance(value, dict) or type(value.get("version")) is not int or value["version"] != 1
            or set(value) - {"version", "licenses", "origins", "max_bytes"}):
        return None
    licenses = value.get("licenses")
    origins = value.get("origins", ["starter", "proposed-by-agent"])
    size = value.get("max_bytes")
    if (not isinstance(licenses, list) or not licenses
            or not all(isinstance(item, str) and item.strip() and len(item) <= 64 for item in licenses)
            or not isinstance(origins, list) or not all(
                item in ("teacher", "starter", "proposed-by-agent") for item in origins)
            or ("max_bytes" in value and (type(size) is not int or size < 1))):
        return None
    return {item.casefold() for item in licenses}, set(origins), size


class Registry:
    def __init__(self, path):
        self.path = Path(path)
        # Production uses the checked node's contributor directory. Registry
        # and policy are consumed under that same root.
        directory = checked_directory(self.path.parent)
        if os.name == "posix":
            info = directory.lstat()
            if info.st_uid != os.geteuid() or info.st_mode & 0o022:
                raise ValueError("the contributor directory has unsafe ownership or permissions")
        value = parse_json(read_regular(self.path, MAX_REGISTRY, owned=True))
        items = value.get("sources") if isinstance(value, dict) else None
        if type(value.get("version") if isinstance(value, dict) else None) is not int or value["version"] != 1:
            raise ValueError("invalid source registry version")
        if not isinstance(items, list) or len(items) > 1000:
            raise ValueError("invalid source registry inventory")
        self.entries = {}
        for item in items:
            name = item.get("id") if isinstance(item, dict) else None
            if not isinstance(name, str) or not SOURCE_ID.fullmatch(name) or name in self.entries:
                raise ValueError("invalid or duplicate source ID in registry")
            self.entries[name] = item
        self.policy = read_policy(self.path.with_name("source-policy.json"))

    @contextmanager
    def locked(self):
        with registry_lock(self.path.with_name("sources.json.lock"), "preparation"):
            yield Registry(self.path)

    def attests(self, name, pin, required=True):
        """Check registration evidence anchored in the approved contributor root."""
        directory = self.path.parent / "teacher-pins"
        try:
            checked_directory(directory)
            if os.name == "posix":
                info = directory.lstat()
                if info.st_uid != os.geteuid() or info.st_mode & 0o077:
                    raise ValueError("the teacher verification directory must be private")
            raw = read_regular(directory / (name + ".json"), 16384, private=True)
        except FileNotFoundError:
            if required:
                raise ValueError("teacher provenance lacks its verified registration pin") from None
            return False
        value = parse_json(raw)
        if (not isinstance(value, dict) or type(value.get("version")) is not int
                or type(value.get("size_bytes")) is not int or value != dict(pin, version=1, source=name)):
            raise ValueError("teacher provenance differs from its verified registration pin")
        return True

    def approval(self, name):
        row = self.entries.get(name, {})
        origin, decision, license_id, size = (row.get(k) for k in ("origin", "decided_by", "license", "size_bytes"))
        if (row.get("status") != "approved" or decision not in ("human", "policy")
                or origin != "teacher" or row.get("url") != "local:" + name
                or not is_hash(row.get("revision"))
                or not isinstance(license_id, str) or not 0 < len(license_id) <= 64
                or type(size) is not int or size <= 0):
            raise ValueError("no active pinned teacher approval")
        if decision == "policy":
            if self.policy is None:
                raise ValueError("teacher source policy is missing or invalid")
            licenses, origins, maximum = self.policy
            if "teacher" not in origins or license_id.casefold() not in licenses or (maximum is not None and size > maximum):
                raise ValueError("teacher source policy no longer covers the pin")
        return row


@dataclass
class Source:
    name: str
    pin: dict
    model: str
    ids: list
    records: list
    attested: bool


def read_source(root, name, registry, require_attestation=True):
    entry = registry.approval(name)
    directory = checked_directory(root / name)
    if os.name == "posix":
        info = directory.lstat()
        if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) & 0o077:
            raise ValueError("teacher source directory must be private")
    raw = read_regular(directory / "data.jsonl", entry["size_bytes"], private=True)
    revision = hashlib.sha256(raw).hexdigest()
    if revision != entry["revision"] or len(raw) != entry["size_bytes"]:
        raise ValueError("teacher data does not match the approved revision or byte length")
    provenance_path = directory / "provenance.json"
    provenance = read_regular(provenance_path, provenance_path.lstat().st_size, private=True)
    provenance_sha = hashlib.sha256(provenance).hexdigest()
    pin = {
        "revision": revision, "size_bytes": len(raw), "license": entry["license"],
        "provenance_sha256": provenance_sha,
    }
    # Registration writes this separate pin after checking the node's receipts.
    # An approval row or copied provenance file alone cannot attest to origin.
    attested = registry.attests(name, pin, required=require_attestation)
    value = parse_json(provenance)
    teachers = value.get("teacher") if isinstance(value, dict) else None
    if not isinstance(teachers, list) or len(teachers) != 1 or not isinstance(teachers[0], dict):
        raise ValueError("provenance.json names no single teacher model with request IDs")
    model, ids = (teachers[0].get(k) for k in ("model", "request_ids"))
    if (not isinstance(model, str) or not MODEL_ID.fullmatch(model) or model.lower() in ("auto", "off")
            or not isinstance(ids, list) or not ids
            or not all(isinstance(item, str) and REQUEST_ID.fullmatch(item) for item in ids)
            or len(set(ids)) != len(ids)):
        raise ValueError("provenance.json names no single teacher model with ordered request IDs")
    generator = value.get("generator")
    if isinstance(generator, dict) and generator.get("kind") == "distill":
        if len(raw) > MAX_SHARD or len(ids) > 250:
            raise ValueError("distilled shard exceeds its approved format bounds")
    if value.get("license", "teacher-output") != entry["license"]:
        raise ValueError("teacher provenance license differs from the approval")

    allowed, names, records = set(ids), set(), []
    for number, line in enumerate(raw.split(b"\n")):
        if not line.strip():
            continue
        record = parse_json(line)
        if not isinstance(record, dict):
            raise ValueError("invalid teacher record")
        name_in_file = record.get("id", f"data.jsonl:{number}")
        text, requests = record.get("text"), record.get("request_ids")
        if (not isinstance(name_in_file, str) or not name_in_file or "\0" in name_in_file or name_in_file in names
                or not isinstance(text, str) or record.get("model") != model
                or not isinstance(requests, list) or not requests
                or not all(isinstance(item, str) and item in allowed for item in requests)
                or len(set(requests)) != len(requests)):
            raise ValueError("teacher records do not match provenance.json or have invalid names")
        try:
            name_in_file.encode("utf-8")
            text.encode("utf-8")
        except UnicodeEncodeError:
            raise ValueError("teacher record name or text contains an invalid Unicode scalar") from None
        names.add(name_in_file)
        records.append((number, name_in_file, "id" in record, text, requests))
    if type(value.get("records")) is not int or len(records) != value["records"] or not records:
        raise ValueError("the teacher record count does not match provenance.json")
    if list(dict.fromkeys(item for _, _, _, _, requests in records for item in requests)) != ids:
        raise ValueError("the ordered teacher request inventory does not match the records")
    return Source(name, pin, model, ids, records, attested)
