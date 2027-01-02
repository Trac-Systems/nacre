#!/usr/bin/env python3
"""Download the approved data sources and verify each against its pin.

  fetch.py --registry DATA/contributor/sources.json --manifest starter.json --out DIR
           [--only ID ...] [--max-bytes N]

Only entries the person approved in the registry, one by one or through
their standing source policy, are fetched. A starter entry
is fetched from its manifest pin (a file with its sha1 or sha256, or a git
commit). An entry the steering agent proposed (a Hugging Face dataset at a
commit) is fetched file by file from the dataset's tree at that revision;
every file is checked against the object ID the tree lists for it (the LFS
sha256, or the git blob ID of a small file). A mismatch deletes the
download. DIR/<id>/fetched.json records what was verified.

Python standard library only; git for git sources.
"""

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path, PurePosixPath
import urllib.parse
import urllib.request

from export_catalog import checked_directory, file_stamp, json_line, open_regular, read_regular, sync_directory
import fetch_pins
from teacher_sources import Registry, parse_json

CHUNK = 1 << 20
HF = "https://huggingface.co"
COMMIT = re.compile(r"^[0-9a-f]{40}$")
SAFE_ID = re.compile(r"^[a-z0-9][a-z0-9._-]{0,95}$")
TEXT_SUFFIXES = (".jsonl", ".jsonl.gz", ".json", ".txt", ".txt.gz", ".parquet", ".md")


class FetchError(ValueError):
    pass


def load(path):
    with open(path) as handle:
        return json.load(handle)


def approved(registry):
    entries = registry.get("sources", []) if isinstance(registry, dict) else []
    # Teacher text is written on this machine and already lies in its shard: nothing to fetch.
    return {e["id"]: e for e in entries if isinstance(e, dict) and e.get("status") == "approved"
            and e.get("decided_by") in ("human", "policy") and e.get("origin") != "teacher"
            and SAFE_ID.match(str(e.get("id", "")))}


def opener():
    return urllib.request.build_opener(urllib.request.ProxyHandler({}))


def check_url(url, allow_local):
    scheme = urllib.parse.urlparse(url).scheme
    if scheme == "https" or (allow_local and scheme in ("http", "file")):
        return url
    raise FetchError("only https sources are fetched")


def download(url, target, digests, max_bytes, allow_local=False, open_url=None):
    """Stream URL to TARGET, checking size and every digest in DIGESTS."""
    check_url(url, allow_local)
    hashers = {name: (hashlib.new("sha1") if name in ("sha1", "git-blob") else hashlib.new(name))
               for name in digests}
    if "git-blob" in digests:
        hashers["git-blob"].update(b"blob %d\0" % digests["git-blob"][1])
    os.makedirs(os.path.dirname(target), mode=0o700, exist_ok=True)
    size = 0
    request = urllib.request.Request(url, headers={"User-Agent": "nacre-contributor-loop/1"})
    fd, partial = tempfile.mkstemp(dir=os.path.dirname(target))
    try:
        with os.fdopen(fd, "wb") as out, (open_url or opener().open)(request, timeout=120) as reply:
            while True:
                chunk = reply.read(min(CHUNK, max_bytes - size + 1))
                if not chunk:
                    break
                size += len(chunk)
                if size > max_bytes:
                    raise FetchError("download is over the %d byte limit" % max_bytes)
                for hasher in hashers.values():
                    hasher.update(chunk)
                out.write(chunk)
            for name, expected in digests.items():
                want = expected[0] if name == "git-blob" else expected
                if hashers[name].hexdigest() != want:
                    raise FetchError("%s mismatch" % name)
            out.flush()
            os.fsync(out.fileno())
        os.replace(partial, target)
    finally:
        Path(partial).unlink(missing_ok=True)
    return size


def git(repo, *args):
    env = dict(os.environ, GIT_ALLOW_PROTOCOL="", GIT_NO_LAZY_FETCH="1")
    return subprocess.run(["git", "--no-replace-objects", "-C", str(repo), *args],
                          check=True, capture_output=True, env=env).stdout


def git_selection(repo, tree, extensions):
    files = []
    for row in git(repo, "ls-tree", "-r", "-z", tree).split(b"\0"):
        if not row:
            continue
        meta, name = row.split(b"\t", 1)
        mode, kind, oid = meta.split()
        if mode not in (b"100644", b"100755") or kind != b"blob":
            continue
        path = name.decode("utf-8")
        if path.endswith(tuple(extensions)):
            files.append((path, oid.decode("ascii")))
    return sorted(files, key=lambda row: tuple(row[0].split("/")[:-1]) + ("", row[0]))


def git_files(repo, commit, extensions):
    checked_directory(repo)
    checked_directory(repo / ".git")
    if git(repo, "rev-parse", "HEAD").decode().strip() != commit:
        raise FetchError("checkout does not match the pinned commit")
    tree = git(repo, "rev-parse", commit + "^{tree}").decode().strip()
    files = [file_entry(path, int(git(repo, "cat-file", "-s", oid)), {"git-blob": oid})
             for path, oid in git_selection(repo, tree, extensions)]
    return tree, files


def git_filter_support(repo, upload_pack, env):
    """Require the server's filter capability before requesting any pack."""
    command = ["git", "-C", str(repo), "-c", "protocol.version=2", "ls-remote", "--refs",
               *upload_pack, "origin", "refs/heads/__filter_probe__"]
    capabilities = dict(env, GIT_TRACE_PACKET="1")
    supported = False
    with subprocess.Popen(command, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, env=capabilities) as process:
        for line in iter(lambda: process.stderr.readline(CHUNK), b""):
            marker = re.search(rb"packet:\s+(?:ls-remote|git)< fetch=([^\r\n]*)", line)
            if marker and b"filter" in marker[1].split():
                supported = True
        if process.wait() or not supported:
            raise FetchError("the Git server does not offer a filtered transfer")


def git_fetch_pack(repo, allowance, args, env, wants=None):
    """Keep the received objects packed and cap the child's pack writes."""
    if os.name != "posix" or allowance <= 0:
        raise FetchError("a bounded Git pack transfer is unavailable")
    command = [
        sys.executable, "-I", "-c",
        "import os, resource, sys\n"
        "limit = int(sys.argv[1])\n"
        "resource.setrlimit(resource.RLIMIT_FSIZE, (limit, limit))\n"
        "os.execvp('git', sys.argv[2:])",
        str(allowance),
        "git", "--no-replace-objects", "-C", str(repo), "-c", "protocol.version=2",
        "-c", "fetch.unpackLimit=1", "-c", "gc.auto=0", "fetch", "--quiet", "--keep", "--no-tags",
        *args,
    ]
    result = subprocess.run(command, input=wants or b"", stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                            env=env)
    if result.returncode:
        raise FetchError("the bounded Git fetch was refused or exceeded its pack allowance")


def git_storage(repo):
    total = 0
    for folder, dirs, names in os.walk(checked_directory(repo)):
        for directory in dirs:
            checked_directory(Path(folder) / directory)
        for name in names:
            with open_regular(Path(folder) / name) as handle:
                total += os.fstat(handle.fileno()).st_size
    return total


def git_pack_inventory(repo, allowed, max_bytes):
    packs = repo / ".git" / "objects" / "pack"
    stored = git_storage(repo)
    if stored > max_bytes:
        raise FetchError("Git pack storage exceeds the byte limit")
    for index in packs.glob("*.idx"):
        for line in git(repo, "verify-pack", "-v", str(index)).splitlines():
            fields = line.split()
            if len(fields) >= 2 and fields[1] == b"blob" and fields[0].decode("ascii") not in allowed:
                raise FetchError("the Git server returned a blob outside the requested selection")
    return stored


def materialize_git(repo, files):
    for row in files:
        path = repo / row["path"]
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        oid = row["hash"]["git-blob"]
        env = dict(os.environ, GIT_ALLOW_PROTOCOL="", GIT_NO_LAZY_FETCH="1")
        command = ["git", "--no-replace-objects", "-C", str(repo), "cat-file", "blob", oid]
        with subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=env) as process:
            try:
                with path.open("xb") as handle:
                    remaining = row["bytes"]
                    while remaining:
                        chunk = process.stdout.read(min(CHUNK, remaining))
                        if not chunk:
                            raise FetchError("Git blob ended before its declared length")
                        handle.write(chunk)
                        remaining -= len(chunk)
                    if process.stdout.read(1) or process.wait():
                        raise FetchError("Git blob differs from its declared length")
            finally:
                if process.poll() is None:
                    process.kill()


def fetch_git(pin, directory, allow_local, max_bytes):
    repository = check_url(pin["repository"], allow_local)
    commit = pin["hash"]["git"]
    repo = directory / "repo"
    repo.mkdir(mode=0o700)
    git(repo, "init", "-q", "--template=")
    git(repo, "remote", "add", "origin", repository)
    env = dict(os.environ, GIT_ALLOW_PROTOCOL="https:file:http" if allow_local else "https", GIT_TRACE_PACKET="0")
    upload_pack = (["--upload-pack=git -c uploadpack.allowFilter=true "
                    "-c uploadpack.allowReachableSHA1InWant=true upload-pack"]
                   if allow_local and urllib.parse.urlsplit(repository).scheme == "file" else [])
    allowance = max_bytes - git_storage(repo)
    if allowance <= 0:
        raise FetchError("Git repository storage exceeds the byte limit")
    git_filter_support(repo, upload_pack, env)
    git_fetch_pack(repo, allowance,
                   [*upload_pack, "--filter=blob:none", "--depth=1", "origin", commit], env)
    stored = git_pack_inventory(repo, set(), max_bytes)
    if git(repo, "rev-parse", "FETCH_HEAD").decode().strip() != commit:
        raise FetchError("fetched Git commit differs from its pin")
    git(repo, "update-ref", "--no-deref", "HEAD", commit)
    tree = git(repo, "rev-parse", commit + "^{tree}").decode().strip()
    selection = git_selection(repo, tree, pin["extensions"])
    if not selection:
        raise FetchError("pinned Git tree has no matching files")
    for path, oid in selection:
        file_entry(path, 0, {"git-blob": oid})
        fetch_pins.path_parts(path)
    oids = {oid for _, oid in selection}
    git_fetch_pack(repo, max_bytes - stored, [*upload_pack, "--no-filter", "--stdin", "origin"], env,
                   "".join(oid + "\n" for oid in sorted(oids)).encode())
    stored = git_pack_inventory(repo, oids, max_bytes)
    tree, files = git_files(repo, commit, pin["extensions"])
    if stored + sum(row["bytes"] for row in files) > max_bytes:
        raise FetchError("Git packs and selected files exceed the byte limit")
    materialize_git(repo, files)
    if git_storage(repo) > max_bytes:
        raise FetchError("Git repository storage exceeds the byte limit")
    return tree, files


def file_entry(path, size, hashes):
    if (not isinstance(path, str) or not path or "\\" in path or "\0" in path
            or PurePosixPath(path).is_absolute() or any(part in ("", ".", "..", ".git") for part in path.split("/"))
            or type(size) is not int or size < 0
            or not isinstance(hashes, dict) or not hashes):
        raise FetchError("invalid pinned file path, length or hashes")
    widths = {"sha1": 40, "git-blob": 40, "sha256": 64}
    if any(key not in widths or not isinstance(value, str)
           or not re.fullmatch(r"[0-9a-f]{%d}" % widths[key], value) for key, value in hashes.items()):
        raise FetchError("invalid pinned file digest")
    return {"path": path, "bytes": size, "hash": hashes}


def file_evidence(root, row, check, private=False, identities=None):
    name, size, pinned = row["path"], row["bytes"], row["hash"]
    path = root
    for part in name.split("/")[:-1]:
        path = checked_directory(path / part)
    path /= name.split("/")[-1]
    hashers = {key: hashlib.new("sha1" if key == "git-blob" else key) for key in pinned | {"sha256": None}}
    if "git-blob" in hashers:
        hashers["git-blob"].update(b"blob %d\0" % size)
    with open_regular(path) as handle:
        before = os.fstat(handle.fileno())
        if before.st_nlink != 1 or before.st_size != size:
            raise FetchError("fetched file length or link count differs from its pin")
        if private and os.name == "posix" and (before.st_uid != os.geteuid() or before.st_mode & 0o077):
            raise FetchError("fetched file must be private")
        count = 0
        for chunk in iter(lambda: handle.read(CHUNK), b""):
            check()
            count += len(chunk)
            for hasher in hashers.values():
                hasher.update(chunk)
        after = os.fstat(handle.fileno())
    if (count != size or file_stamp(before) != file_stamp(after) or file_stamp(after) != file_stamp(path.lstat())
            or any(hashers[key].hexdigest() != value for key, value in pinned.items())):
        raise FetchError("fetched file bytes differ from their pin")
    if identities is not None:
        identities[path] = file_stamp(after)
    return dict(row, sha256=hashers["sha256"].hexdigest())


def hf_tree(name, revision, base, open_url):
    files, cursor = [], "%s/api/datasets/%s/tree/%s?recursive=true" % (base, name, revision)
    origin = urllib.parse.urlsplit(cursor)
    seen = set()
    while cursor:
        parsed = urllib.parse.urlsplit(cursor)
        if ((parsed.scheme, parsed.netloc, parsed.path) != (origin.scheme, origin.netloc, origin.path)
                or parsed.fragment or cursor in seen):
            raise FetchError("dataset tree pagination changed the approved endpoint or repeated a page")
        seen.add(cursor)
        request = urllib.request.Request(cursor, headers={"User-Agent": "nacre-contributor-loop/1"})
        with open_url(request, timeout=60) as reply:
            page = reply.read((8 << 20) + 1)
            links = reply.headers.get("Link", "")
        if len(page) > 8 << 20:
            raise FetchError("dataset tree page exceeds its byte limit")
        listing = parse_json(page)
        if not isinstance(listing, list) or not all(isinstance(item, dict) for item in listing):
            raise FetchError("dataset tree page has an invalid shape")
        files.extend(item for item in listing if item.get("type") == "file")
        successors = re.findall(r'<([^>]+)>;\s*rel="next"', links)
        if len(successors) > 1:
            raise FetchError("dataset tree lists multiple next pages")
        cursor = urllib.parse.urljoin(cursor, successors[0]) if successors else None
    return files


DATASET_URL = re.compile(r"https://huggingface\.co/datasets/([A-Za-z0-9][A-Za-z0-9._-]*/"
                         r"[A-Za-z0-9][A-Za-z0-9._-]*)/tree/([0-9a-f]{40})")


def dataset(entry):
    match = DATASET_URL.fullmatch(entry["url"])
    if not match or match[2] != entry["revision"]:
        raise FetchError("source URL is not its pinned dataset tree")
    return match.groups()


def dataset_files(tree):
    files = []
    for item in tree:
        path = item["path"]
        if not path.endswith(TEXT_SUFFIXES) or path.rsplit("/", 1)[-1].lower() == "readme.md":
            continue
        lfs = item.get("lfs") or {}
        size = lfs.get("size", item.get("size"))
        hashes = {"sha256": lfs["oid"]} if lfs.get("oid") else {"git-blob": item.get("oid")}
        files.append(file_entry(path, size, hashes))
    available = sorted(files, key=lambda row: row["path"])
    if len({row["path"] for row in available}) != len(available):
        raise FetchError("dataset tree contains duplicate paths")
    return available


def within_budget(files, max_bytes):
    remaining = max_bytes
    for row in files:
        if row["bytes"] <= remaining:
            remaining -= row["bytes"]
            yield row


def check_approval(entry, policy=None, max_bytes=None):
    if (not isinstance(entry, dict) or not isinstance(entry.get("id"), str) or not SAFE_ID.fullmatch(entry["id"])
            or entry.get("status") != "approved" or entry.get("decided_by") not in ("human", "policy")
            or entry.get("origin") not in ("starter", "proposed-by-agent", "added-by-human")
            or not all(isinstance(entry.get(k), str) and entry[k].strip() for k in ("url", "revision", "license", "license_evidence_url"))):
        raise FetchError("no active pinned fetched approval with a license")
    if entry["decided_by"] == "policy":
        if policy is None:
            raise FetchError("fetched source policy is missing or invalid")
        licenses, origins, cap = policy
        size = versioned_inventory(entry)[1] if fetch_pins.version_two(entry) else entry.get("size_bytes")
        if (entry["license"].casefold() not in licenses or entry["origin"] not in origins
                or cap is not None and (type(size) is not int or not 0 <= size <= cap
                                        or max_bytes is not None and max_bytes > cap)):
            raise FetchError("fetched source policy no longer covers the pin")


def check_pin(entry, pin):
    """The reviewed pin must still match the approved source identity."""
    selection = fetch_pins.git_selection(entry)
    if selection is not None and (not isinstance(pin, dict) or pin.get("kind") != "git"
                                  or pin.get("extensions") != selection["extensions"]):
        raise FetchError("Git selection differs from the approved pin")
    if pin is None:
        if entry["origin"] != "proposed-by-agent":
            raise FetchError("fetched source has no reviewed pin")
        dataset(entry)
        return
    changed = [key for key in ("id", "url", "revision", "license", "license_evidence_url", "size_bytes")
               if pin.get(key) != entry.get(key)]
    if changed:
        raise FetchError("manifest pin changed since approval: " + ", ".join(changed))
    if pin.get("kind") == "git":
        if (not COMMIT.fullmatch(entry["revision"]) or pin.get("hash") != {"git": entry["revision"]}
                or not isinstance(pin.get("extensions"), list) or not pin["extensions"]
                or not all(isinstance(suffix, str) and suffix.startswith(".") for suffix in pin["extensions"])):
            raise FetchError("invalid reviewed commit or extensions")
    elif pin.get("kind") != "file" or not isinstance(pin.get("format"), str):
        raise FetchError("invalid reviewed file format")


def verify_files(directory, entry, evidence, max_bytes, check):
    pin = evidence["pin"]
    check_pin(entry, pin)
    if pin is None:
        if evidence.get("dataset") != list(dataset(entry)):
            raise FetchError("dataset tree differs from the approved revision")
        tree = evidence["tree"]
        rows = [file_entry(row["path"], row["bytes"], row["hash"]) for row in tree]
        paths = [row["path"] for row in rows]
        if paths != sorted(set(paths)):
            raise FetchError("dataset tree inventory is invalid")
        files = list(within_budget(rows, max_bytes))
        return {"format": "dataset-files", "files": check_inventory(directory / "files", files, check)}
    if pin["kind"] == "git":
        commit = entry["revision"]
        tree, files = git_files(directory / "repo", commit, pin["extensions"])
        if evidence.get("tree") != tree:
            raise FetchError("checkout tree differs from the pinned tree")
        if git_storage(directory / "repo") > max_bytes:
            raise FetchError("Git repository storage exceeds the byte limit")
        return {"format": "git-tree", "git": commit, "extensions": pin["extensions"],
                "files": [file_evidence(directory / "repo", row, check) for row in files]}
    name = Path(urllib.parse.urlparse(pin["url"]).path).name
    root = checked_directory(directory / "files")
    size = (root / name).lstat().st_size
    if size > max_bytes or (entry.get("size_bytes") is not None and size != entry["size_bytes"]):
        raise FetchError("fetched file length differs from its approved bound")
    return {"format": pin["format"], "files": check_inventory(root, [file_entry(name, size, pin["hash"])], check)}


def check_inventory(root, rows, check, private=False, identities=None):
    if not rows:
        raise FetchError("dataset has no files within its byte limit")
    actual, directories = set(), set()
    for folder, dirs, names in os.walk(checked_directory(root)):
        for directory in dirs:
            child = checked_directory(Path(folder) / directory)
            directories.add(child.relative_to(root).as_posix())
        actual.update((Path(folder) / name).relative_to(root).as_posix() for name in names)
    paths = {row["path"] for row in rows}
    parents = {parent.as_posix() for path in paths for parent in PurePosixPath(path).parents
               if parent != PurePosixPath(".")}
    if actual != paths or private and directories != parents:
        raise FetchError("fetched file inventory differs from the pinned tree")
    return [file_evidence(root, row, check, private, identities) for row in rows]


def checked_record(directory, entry, evidence, max_bytes, check=lambda: None):
    return {"version": 1, "id": entry["id"], "revision": entry["revision"], "license": entry["license"],
            "approval": entry, "evidence": evidence, "max_bytes": max_bytes,
            **verify_files(directory, entry, evidence, max_bytes, check)}


def evidence_bytes(path):
    return read_regular(path, 8 << 20, private=True)


def read_evidence(path):
    return parse_json(evidence_bytes(path))


def paired_evidence(directory, registry, *, exact):
    pins = checked_directory(registry.path.parent / "fetch-pins")
    if os.name == "posix" and (pins.stat().st_uid != os.geteuid() or pins.stat().st_mode & 0o077):
        raise FetchError("fetch evidence directory must be private")
    raw = evidence_bytes(directory / "fetched.json")
    independent = evidence_bytes(pins / (directory.name + ".json"))
    if independent != raw and (exact or parse_json(independent) != parse_json(raw)):
        raise FetchError("fetched evidence differs from the independent copy")
    return raw


def recheck_evidence(directory, registry, entry, record, digest, identities=None):
    if registry.entries.get(directory.name) != entry:
        raise FetchError("fetched source approval changed while checking the pin")
    check_actual_policy(entry, registry.policy, record)
    if hashlib.sha256(paired_evidence(directory, registry, exact=record["version"] == 2)).hexdigest() != digest:
        raise FetchError("fetched evidence changed while checking the pin")
    if identities is not None and any(file_stamp(path.lstat()) != identity for path, identity in identities.items()):
        raise FetchError("fetched file identity changed while checking the pin")


def verified_fetched(directory, registry, *, check=lambda: None, identities=None):
    """Recheck the approval and independently retained fetch evidence against local bytes."""
    directory = checked_directory(Path(directory))
    checked_directory(directory.parent)
    entry = registry.entries.get(directory.name)
    check_approval(entry, registry.policy)
    expected_version = 2 if fetch_pins.version_two(entry) else 1
    raw = paired_evidence(directory, registry, exact=expected_version == 2)
    record = parse_json(raw)
    if (not isinstance(record, dict) or type(record.get("version")) is not int
            or record["version"] != expected_version):
        raise FetchError("fetched evidence differs from the current approved source")
    if expected_version == 2:
        observed = {}
        rebuilt = checked_version_two(directory, entry, check, observed)
    else:
        observed = None
        max_bytes = record["max_bytes"]
        if type(max_bytes) is not int or max_bytes <= 0:
            raise FetchError("invalid fetch byte bound")
        rebuilt = checked_record(directory, entry, record["evidence"], max_bytes, check)
    if rebuilt != record or expected_version == 2 and json_line(rebuilt) != json_line(record):
        raise FetchError("fetched file evidence differs from the approved inventory")
    digest = hashlib.sha256(raw).hexdigest()
    with registry.locked() as fresh:
        recheck_evidence(directory, fresh, entry, rebuilt, digest, observed)
    if identities is not None and observed is not None:
        identities.clear()
        identities.update(observed)
    return record, digest


def check_actual_policy(entry, policy, record):
    total = sum(row["bytes"] for row in record["files"])
    check_approval(entry, policy, total)


def versioned_inventory(entry):
    try:
        rows, total = fetch_pins.inventory(entry)
    except ValueError as error:
        raise FetchError(str(error)) from None
    decision = entry.get("decided_at")
    if type(decision) is not int or not 0 <= decision <= fetch_pins.U64:
        raise FetchError("invalid version 2 approval decision")
    return rows, total


def checked_version_two(directory, entry, check=lambda: None, identities=None):
    rows, _ = versioned_inventory(entry)
    if {path.name for path in checked_directory(directory).iterdir()} - {"files", "fetched.json"}:
        raise FetchError("version 2 source contains unexpected files")
    check_inventory(directory / "files", [
        file_entry(row["path"], row["bytes"], {"sha256": row["sha256"]}) for row in rows
    ], check, private=True, identities=identities)
    return {"version": 2, "approval": fetch_pins.approval(entry), "files": rows}


def version_two_urls(entry, rows, base):
    source = urllib.parse.urlsplit(entry["url"])
    match = DATASET_URL.fullmatch(entry["url"])
    if match is not None:
        name, revision = dataset(entry)
        root = f"{base}/datasets/{name}/resolve/{revision}/"
        return [root + urllib.parse.quote(row["path"]) for row in rows]
    if len(rows) == 1 and urllib.parse.unquote(source.path.rsplit("/", 1)[-1]) == rows[0]["path"]:
        return [entry["url"]]
    if source.query or source.fragment:
        raise FetchError("version 2 inventory requires an unambiguous source URL")
    return [urllib.parse.urljoin(entry["url"], urllib.parse.quote(row["path"])) for row in rows]


def download_version_two(entry, legacy, directory, max_bytes, allow_local, open_url, base, identities):
    rows, total = versioned_inventory(entry)
    if total > max_bytes:
        raise FetchError("pinned inventory exceeds the byte limit")
    distribution = {}
    if legacy is not None:
        check_pin(entry, legacy)
        if legacy["kind"] != "file":
            raise FetchError("version 2 inventory has an incompatible distribution checksum")
        name = urllib.parse.unquote(urllib.parse.urlsplit(legacy["url"]).path.rsplit("/", 1)[-1])
        hashes = file_entry(name, 0, legacy["hash"])["hash"]
        matches = [row for row in rows if row["path"].rsplit("/", 1)[-1] == name]
        if len(matches) != 1 or ("sha256" in hashes and hashes["sha256"] != matches[0]["sha256"]):
            raise FetchError("distribution checksum does not match the pinned inventory")
        distribution[matches[0]["path"]] = hashes
    for row, url in zip(rows, version_two_urls(entry, rows, base)):
        path, size = row["path"], row["bytes"]
        hashes = {"sha256": row["sha256"], **distribution.get(path, {})}
        if download(url, str(directory / "files" / path), hashes, size, allow_local, open_url) != size:
            raise FetchError("fetched file length differs from its pin")
    return checked_version_two(directory, entry, identities=identities)


def write_evidence(path, record):
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as handle:
            temporary = Path(handle.name)
            handle.write(json_line(record))
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
        sync_directory(path.parent)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def fetch(entry, pin, out, max_bytes, allow_local=False, open_url=None, base=HF, registry=None):
    if type(max_bytes) is not int or max_bytes <= 0:
        raise FetchError("fetch byte limit must be positive")
    policy = registry.policy if registry else None
    check_approval(entry, policy)
    version_two = fetch_pins.version_two(entry)
    if version_two:
        if registry is None or registry.entries.get(entry["id"]) != entry:
            raise FetchError("version 2 inventory requires its approved local registry")
        rows, total = versioned_inventory(entry)
        if total > max_bytes:
            raise FetchError("pinned inventory exceeds the byte limit")
        check_actual_policy(entry, policy, {"files": rows})
    else:
        check_pin(entry, pin)
    root = Path(out)
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    checked_directory(root)
    directory = root / entry["id"]
    marker = directory / "fetched.json"
    if os.path.lexists(directory):
        checked_directory(directory)
        if registry is not None:
            record, _ = verified_fetched(directory, registry)
        else:
            saved = read_evidence(marker)
            if saved.get("version") != 1:
                raise FetchError("existing download has no verified fetch evidence")
            record = checked_record(directory, entry, saved["evidence"], saved["max_bytes"])
            if saved != record:
                raise FetchError("fetched file evidence differs from the approved inventory")
        if ((not version_two and record["evidence"]["pin"] != pin)
                or sum(row["bytes"] for row in record["files"]) > max_bytes):
            raise FetchError("saved fetch differs from the current pin or byte limit")
        return record

    with tempfile.TemporaryDirectory(prefix=".fetch-", dir=root) as temporary:
        stage = Path(temporary) / entry["id"]
        stage.mkdir(mode=0o700)
        identities = {}
        record = (download_version_two(entry, pin, stage, max_bytes, allow_local, open_url, base, identities)
                  if version_two else download_source(entry, pin, stage, max_bytes, allow_local, open_url, base, policy))
        write_evidence(stage / "fetched.json", record)
        if registry is not None:
            with registry.locked() as fresh:
                retain_evidence(fresh, entry, record)
                recheck_evidence(stage, fresh, entry, record, hashlib.sha256(json_line(record)).hexdigest(), identities)
                stage.rename(directory)
        else:
            stage.rename(directory)
        sync_directory(root)
    return record


def download_source(entry, pin, directory, max_bytes, allow_local, open_url, base, policy):
    evidence = {"pin": pin}
    if policy and entry["decided_by"] == "policy" and policy[2] is not None:
        max_bytes = min(max_bytes, policy[2])
    if pin is None:
        name, revision = dataset(entry)
        open_url = open_url or opener().open
        files = dataset_files(hf_tree(name, revision, base, open_url))
        evidence.update(dataset=[name, revision], tree=files)
        for row in within_budget(files, max_bytes):
            path = row["path"]
            url = "%s/datasets/%s/resolve/%s/%s" % (base, name, revision, urllib.parse.quote(path))
            digests = {key: (value, row["bytes"]) if key == "git-blob" else value
                       for key, value in row["hash"].items()}
            download(url, str(directory / "files" / path), digests, row["bytes"], allow_local, open_url)
    elif pin["kind"] == "git":
        evidence["tree"], _ = fetch_git(pin, directory, allow_local, max_bytes)
    else:
        name = Path(urllib.parse.urlparse(pin["url"]).path).name
        file_entry(name, 0, pin["hash"])
        download(pin["url"], str(directory / "files" / name), pin["hash"], max_bytes, allow_local, open_url)

    return checked_record(directory, entry, evidence, max_bytes)


def retain_evidence(fresh, entry, record):
    if fresh.entries.get(entry["id"]) != entry:
        raise FetchError("fetched source approval changed during the fetch")
    check_actual_policy(entry, fresh.policy, record)
    pins = fresh.path.parent / "fetch-pins"
    pins.mkdir(mode=0o700, exist_ok=True)
    checked_directory(pins)
    if os.name == "posix" and (pins.stat().st_uid != os.geteuid() or pins.stat().st_mode & 0o077):
        raise FetchError("fetch evidence directory must be private")
    independent = pins / (entry["id"] + ".json")
    if os.path.lexists(independent):
        raw = evidence_bytes(independent)
        if raw != json_line(record) and (record["version"] == 2 or parse_json(raw) != record):
            raise FetchError("existing independent fetch evidence differs")
    else:
        write_evidence(independent, record)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--registry", required=True)
    parser.add_argument("--manifest")
    parser.add_argument("--out", required=True)
    parser.add_argument("--only", nargs="*")
    parser.add_argument("--max-bytes", type=int)
    args = parser.parse_args(argv)
    try:
        manifest = load(args.manifest)["sources"] if args.manifest else []
        pins = {source["id"]: source for source in manifest}
        if len(pins) != len(manifest):
            raise FetchError("duplicate source in the reviewed manifest")
        registry = Registry(args.registry)
    except (OSError, ValueError, KeyError, TypeError) as error:
        parser.exit(1, f"fetch: {error}\n")
    chosen = approved({"sources": list(registry.entries.values())})
    if args.only:
        chosen = {k: v for k, v in chosen.items() if k in args.only}
    if not chosen:
        print("no approved source to fetch", file=sys.stderr)
        return 1
    failed = 0
    for ident, entry in sorted(chosen.items()):
        try:
            maximum = args.max_bytes
            if maximum is None:
                maximum = versioned_inventory(entry)[1] if fetch_pins.version_two(entry) else 2 << 30
            record = fetch(entry, pins.get(ident), args.out, maximum, registry=registry)
            print(json.dumps({"fetched": ident, "files": len(record.get("files", [])) or 1}))
        except (OSError, subprocess.CalledProcessError, ValueError, KeyError, TypeError) as error:
            failed += 1
            reason = str(error) if isinstance(error, FetchError) else type(error).__name__
            print(json.dumps({"failed": ident, "reason": reason[:300]}), file=sys.stderr)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
