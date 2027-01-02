"""The closed registry inventory for verified fetched transforms."""

import re
import unicodedata

U64 = (1 << 64) - 1
APPROVAL_FIELDS = ("id", "origin", "url", "revision", "license", "license_evidence_url",
                   "size_bytes", "status", "decided_by", "decided_at")
CODECS = {"none-v1": "", "gzip-v1": ".gz", "bzip2-v1": ".bz2"}
DEVICE = re.compile(r"(?:CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|(?:COM|LPT)[1-9¹²³])\Z", re.IGNORECASE)


def positive(value):
    return type(value) is int and 0 < value <= U64


def path_parts(path):
    if not isinstance(path, str) or not path or any(char in path for char in "\\:\0"):
        raise ValueError("invalid pinned file path")
    path.encode("utf-8")
    parts = path.split("/")
    if any(part.casefold() in ("", ".", "..", ".git") or part.endswith((".", " "))
           or DEVICE.fullmatch(part.split(".")[0].rstrip()) for part in parts):
        raise ValueError("invalid pinned file path")
    return parts


def approval(entry):
    return {key: entry.get(key) for key in APPROVAL_FIELDS}


def git_selection(entry):
    """The reviewed commit and ordered suffixes for an uncompressed Git tree."""
    pin = entry.get("fetch_pin")
    if not isinstance(pin, dict) or "git" not in pin:
        return None
    suffixes = pin.get("extensions")
    if (set(pin) != {"git", "extensions"} or not isinstance(pin["git"], str)
            or not re.fullmatch(r"[a-f0-9]{40}", pin["git"]) or pin["git"] != entry.get("revision")
            or not isinstance(suffixes, list) or not suffixes
            or not all(isinstance(suffix, str) and suffix.startswith(".") and len(suffix) > 1
                       and not any(c in suffix for c in "/\\\0") for suffix in suffixes)
            or len(set(suffixes)) != len(suffixes)):
        raise ValueError("invalid Git fetch pin")
    return pin


def version_two(entry):
    return "fetch_pin" in entry and git_selection(entry) is None


def approved_size(entry):
    """Validate either pin shape before a decision or a policy size comparison."""
    if version_two(entry):
        return inventory(entry)[1]
    return entry.get("size_bytes")


def inventory(entry):
    pin = entry.get("fetch_pin")
    if (not isinstance(pin, dict) or set(pin) != {"version", "files"} or type(pin["version"]) is not int
            or pin["version"] != 2 or not isinstance(pin["files"], list) or not pin["files"]):
        raise ValueError("invalid version 2 fetch pin")
    paths = {}
    seen = set()
    total = 0
    for row in pin["files"]:
        if not isinstance(row, dict):
            raise ValueError("invalid version 2 file pin")
        kind = row.get("format")
        fields = {"path", "bytes", "sha256", "codec", "format"}
        if kind == "parquet-v1":
            fields.add("column")
        if (set(row) != fields or not positive(row["bytes"])
                or not isinstance(row["sha256"], str) or not re.fullmatch(r"[a-f0-9]{64}", row["sha256"])
                or not isinstance(row["codec"], str) or row["codec"] not in CODECS):
            raise ValueError("invalid version 2 file pin")
        parts = path_parts(row["path"])
        key = tuple(unicodedata.normalize("NFC", part).casefold() for part in parts)
        if key in seen:
            raise ValueError("duplicate or aliased pinned file path")
        seen.add(key)
        for end in range(1, len(parts) + 1):
            original = tuple(parts[:end])
            if paths.setdefault(key[:end], original) != original:
                raise ValueError("aliased pinned path component")
        name, suffix = parts[-1], CODECS[row["codec"]]
        if suffix and not name.endswith(suffix):
            raise ValueError("pinned path does not match its codec")
        name = name.removesuffix(suffix) if suffix else name
        trees = name == "trees.jsonl" or name.endswith(".trees.jsonl")
        if not (
            kind == "text-v1" and name.endswith((".txt", ".md"))
            or kind == "jsonl-v1" and name.endswith(".jsonl") and not trees
            or kind == "json-v1" and name.endswith(".json")
            or kind == "trees-v1" and trees
            or kind == "mediawiki-v1" and re.search(r"\.xml(?:-p[0-9]+p[0-9]+)?\Z", name)
            or kind == "parquet-v1" and name.endswith(".parquet") and not suffix
            and isinstance(row["column"], str) and row["column"] and row["column"].encode("utf-8")
        ):
            raise ValueError("pinned path or column does not match its format")
        total += row["bytes"]
    if any(key[:end] in seen for key in seen for end in range(1, len(key))):
        raise ValueError("pinned path refers to a file and directory")
    declared = entry.get("size_bytes")
    if total > U64 or declared is not None and (not positive(declared) or declared != total):
        raise ValueError("stored lengths differ from the approved size")
    return pin["files"], total
