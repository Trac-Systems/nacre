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
import shutil
import subprocess
import sys
import urllib.parse
import urllib.request

CHUNK = 1 << 20
HF = "https://huggingface.co"
COMMIT = re.compile(r"^[0-9a-f]{40}$")
SAFE_ID = re.compile(r"^[a-z0-9][a-z0-9._-]{0,95}$")
TEXT_SUFFIXES = (".jsonl", ".jsonl.gz", ".json", ".txt", ".txt.gz", ".parquet", ".md")


class FetchError(RuntimeError):
    pass


def load(path):
    with open(path) as handle:
        return json.load(handle)


def approved(registry):
    entries = registry.get("sources", []) if isinstance(registry, dict) else []
    return {e["id"]: e for e in entries if isinstance(e, dict) and e.get("status") == "approved"
            and e.get("decided_by") in ("human", "policy") and SAFE_ID.match(str(e.get("id", "")))}


def opener():
    return urllib.request.build_opener(urllib.request.ProxyHandler({}))


def check_url(url, allow_local):
    scheme = urllib.parse.urlparse(url).scheme
    if scheme == "https" or (allow_local and scheme in ("http", "file")):
        return url
    raise FetchError("only https sources are fetched: %s" % url)


def download(url, target, digests, max_bytes, allow_local=False, open_url=None):
    """Stream URL to TARGET, checking size and every digest in DIGESTS."""
    check_url(url, allow_local)
    hashers = {name: (hashlib.new("sha1") if name in ("sha1", "git-blob") else hashlib.new(name))
               for name in digests}
    if "git-blob" in digests:
        hashers["git-blob"].update(b"blob %d\0" % digests["git-blob"][1])
    partial = target + ".part"
    os.makedirs(os.path.dirname(target), mode=0o755, exist_ok=True)
    size = 0
    request = urllib.request.Request(url, headers={"User-Agent": "nacre-contributor-loop/1"})
    with (open_url or opener().open)(request, timeout=120) as reply, open(partial, "wb") as out:
        while True:
            chunk = reply.read(CHUNK)
            if not chunk:
                break
            size += len(chunk)
            if size > max_bytes:
                out.close()
                os.remove(partial)
                raise FetchError("%s is over the %d byte limit" % (url, max_bytes))
            for hasher in hashers.values():
                hasher.update(chunk)
            out.write(chunk)
    for name, expected in digests.items():
        want = expected[0] if name == "git-blob" else expected
        if hashers[name].hexdigest() != want:
            os.remove(partial)
            raise FetchError("%s: %s mismatch" % (url, name))
    os.replace(partial, target)
    return size


def fetch_git(entry, directory, allow_local):
    repository = check_url(entry["repository"], allow_local)
    commit = entry["hash"]["git"]
    if not COMMIT.match(commit):
        raise FetchError("bad commit")
    repo = os.path.join(directory, "repo")
    if os.path.isdir(os.path.join(repo, ".git")):
        head = subprocess.run(["git", "-C", repo, "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
        if head == commit:
            return {"git": commit}
        shutil.rmtree(repo)
    os.makedirs(repo, exist_ok=True)
    run = lambda *args: subprocess.run(["git", "-C", repo, *args], check=True, capture_output=True)
    run("init", "-q")
    run("fetch", "-q", "--depth", "1", repository, commit)
    run("-c", "advice.detachedHead=false", "checkout", "-q", "--detach", "FETCH_HEAD")
    head = subprocess.run(["git", "-C", repo, "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
    if head != commit:
        shutil.rmtree(repo)
        raise FetchError("the checkout is %s, not the pinned %s" % (head, commit))
    return {"git": commit}


def hf_tree(name, revision, base, open_url):
    files, cursor = [], "%s/api/datasets/%s/tree/%s?recursive=true" % (base, name, revision)
    request = urllib.request.Request(cursor, headers={"User-Agent": "nacre-contributor-loop/1"})
    with open_url(request, timeout=60) as reply:
        listing = json.loads(reply.read(8 << 20))
    for item in listing:
        if isinstance(item, dict) and item.get("type") == "file":
            files.append(item)
    return files


def fetch_proposed(entry, directory, max_bytes, base=HF, open_url=None, allow_local=False):
    match = re.match(r"^https://huggingface\.co/datasets/([^/]+/[^/]+)/tree/([0-9a-f]{40})$", entry.get("url", ""))
    if not match or match.group(2) != entry.get("revision"):
        raise FetchError("%s is not a pinned dataset tree" % entry["id"])
    name, revision = match.groups()
    open_url = open_url or opener().open
    total, done = 0, []
    for item in sorted(hf_tree(name, revision, base, open_url), key=lambda i: i["path"]):
        path = item["path"]
        if not path.endswith(TEXT_SUFFIXES) or ".." in path.split("/") or path.startswith("/"):
            continue
        if os.path.basename(path).lower() == "readme.md":
            # The dataset card describes the data; it is not training text.
            continue
        lfs = item.get("lfs") or {}
        size = lfs.get("size", item.get("size"))
        if not isinstance(size, int) or total + size > max_bytes:
            continue
        if lfs.get("oid"):
            digests = {"sha256": lfs["oid"]}
        elif isinstance(item.get("oid"), str):
            digests = {"git-blob": (item["oid"], size)}
        else:
            continue
        url = "%s/datasets/%s/resolve/%s/%s" % (base, name, revision, urllib.parse.quote(path))
        target = os.path.join(directory, "files", path)
        download(url, target, digests, size, allow_local=allow_local, open_url=open_url)
        total += size
        done.append({"path": path, "bytes": size, "hash": {k: (v if k != "git-blob" else v[0])
                                                            for k, v in digests.items()}})
    if not done:
        raise FetchError("%s has no text file within the byte limit" % entry["id"])
    return done


def check_pin(entry, pin):
    """The manifest pin must still be what the person approved."""
    if pin is None:
        return
    changed = [field for field in ("url", "revision", "license") if pin.get(field) != entry.get(field)]
    if changed:
        raise FetchError("%s changed its %s in the manifest since approval; a new decision is needed" % (
            entry["id"], ", ".join(changed)))


def fetch(entry, pin, out, max_bytes, allow_local=False, open_url=None, base=HF):
    check_pin(entry, pin)
    directory = os.path.join(out, entry["id"])
    os.makedirs(directory, mode=0o755, exist_ok=True)
    record = {"id": entry["id"], "revision": entry.get("revision"), "license": entry.get("license")}
    if pin is not None and pin.get("kind") == "git":
        record.update(fetch_git(pin, directory, allow_local), format="git-tree",
                      extensions=pin.get("extensions", []))
    elif pin is not None and pin.get("kind") == "file":
        name = os.path.basename(urllib.parse.urlparse(pin["url"]).path)
        target = os.path.join(directory, "files", name)
        size = download(pin["url"], target, pin["hash"], max_bytes, allow_local, open_url)
        record.update(format=pin["format"], files=[{"path": name, "bytes": size, "hash": pin["hash"]}])
    elif entry.get("origin") == "proposed-by-agent":
        record.update(format="dataset-files",
                      files=fetch_proposed(entry, directory, max_bytes, base, open_url, allow_local))
    else:
        raise FetchError("%s has no pin to fetch" % entry["id"])
    with open(os.path.join(directory, "fetched.json"), "w") as handle:
        json.dump(record, handle, indent=1, sort_keys=True)
    return record


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--registry", required=True)
    parser.add_argument("--manifest", required=True)
    parser.add_argument("--out", required=True)
    parser.add_argument("--only", nargs="*")
    parser.add_argument("--max-bytes", type=int, default=2 << 30)
    args = parser.parse_args(argv)
    pins = {s["id"]: s for s in load(args.manifest).get("sources", [])}
    chosen = approved(load(args.registry))
    if args.only:
        chosen = {k: v for k, v in chosen.items() if k in args.only}
    if not chosen:
        print("no approved source to fetch", file=sys.stderr)
        return 1
    failed = 0
    for ident, entry in sorted(chosen.items()):
        try:
            record = fetch(entry, pins.get(ident), args.out, args.max_bytes)
            print(json.dumps({"fetched": ident, "files": len(record.get("files", [])) or 1}))
        except (FetchError, OSError, subprocess.CalledProcessError, ValueError) as error:
            failed += 1
            print(json.dumps({"failed": ident, "reason": str(error)[:300]}), file=sys.stderr)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
