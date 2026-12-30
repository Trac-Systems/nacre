#!/usr/bin/env python3
"""Prepare the replacement network release pair and its embedded record.

Run after founding network 1 and exporting its public bundle. The script

1. runs the existing offline verifier on the exported bundle and inventory
   against an independently supplied target Genesis ID and source revision,
   and refuses an export on any network but 1,
2. writes `nacre-network-bundle`, a deterministic uncompressed USTAR archive
   of exactly the inventory's regular files, in inventory order, under
   `founding/`, and copies the inventory byte for byte as
   `nacre-network-bundle.inventory.json`,
3. hashes the exact archive and inventory bytes, and
4. writes `packaging/replaced-networks.json` (spec 13 §3.1) for the next
   attested build.

Usage:

    network_release.py --verifier target/release/nacre-founding \
        --bundle export/founding --inventory export/founding.inventory.json \
        --genesis <64-hex> --revision <64-hex> --tag v0.0.11 \
        --replaced <64-hex> [--replaced <64-hex> ...] \
        --out release-assets [--record packaging/replaced-networks.json]

Only the Python standard library is used. Nothing is downloaded.
"""

import argparse
import hashlib
import json
import os
import re
import stat
import subprocess
import sys

BUNDLE_ASSET = "nacre-network-bundle"
INVENTORY_ASSET = "nacre-network-bundle.inventory.json"
PREFIX = "founding/"
BLOCK = 512
MAX_INVENTORY_BYTES = 64 << 20
HEX = re.compile(r"\A[0-9a-f]{64}\Z")
TAG = re.compile(r"\Av(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\Z")


class Refused(Exception):
    pass


def ustar_header(name, size):
    """The one header form the node accepts: a regular file, an 11-digit
    octal size, zero owners and times, no link name or prefix."""
    raw = name.encode("utf-8")
    if len(raw) >= 100:
        raise Refused(f"member name is too long for a USTAR name field: {name}")
    header = bytearray(BLOCK)
    header[0 : len(raw)] = raw
    header[100:108] = b"0000644\0"
    header[108:116] = b"0000000\0"
    header[116:124] = b"0000000\0"
    header[124:136] = b"%011o\0" % size
    header[136:148] = b"00000000000\0"
    header[148:156] = b" " * 8
    header[156:157] = b"0"
    header[257:265] = b"ustar\x0000"
    header[329:337] = b"0000000\0"
    header[337:345] = b"0000000\0"
    header[148:156] = b"%06o\0 " % sum(header)
    return bytes(header)


def sha256_file(path):
    digest = hashlib.sha256()
    length = 0
    with open(path, "rb") as file:
        while True:
            chunk = file.read(1 << 20)
            if not chunk:
                break
            digest.update(chunk)
            length += len(chunk)
    return length, digest.hexdigest()


def tree(root):
    """Every regular file below `root` by `/`-separated name. Links and
    other kinds refuse."""
    names = []
    for directory, subdirectories, files in os.walk(root, followlinks=False):
        for name in subdirectories + files:
            path = os.path.join(directory, name)
            mode = os.lstat(path).st_mode
            if stat.S_ISLNK(mode):
                raise Refused(f"link in the bundle: {path}")
            if name in files:
                if not stat.S_ISREG(mode):
                    raise Refused(f"not a regular file: {path}")
                names.append(os.path.relpath(path, root).replace(os.sep, "/"))
    return sorted(names, key=lambda name: name.encode("utf-8"))


def create_new(path):
    return os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644), "wb")


def write_archive(bundle, inventory, out):
    with create_new(out) as archive:
        for entry in inventory["files"]:
            name = entry["name"]
            with open(os.path.join(bundle, *name.split("/")), "rb") as member:
                raw = member.read(entry["length"] + 1)
            if len(raw) != entry["length"] or hashlib.sha256(raw).hexdigest() != entry["sha256"]:
                raise Refused(f"{name} differs from its inventory length or SHA-256")
            archive.write(ustar_header(PREFIX + name, len(raw)))
            archive.write(raw)
            archive.write(b"\0" * (-len(raw) % BLOCK))
        archive.write(b"\0" * (2 * BLOCK))
        archive.flush()
        os.fsync(archive.fileno())


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--verifier", required=True, help="the nacre-founding executable")
    parser.add_argument("--bundle", required=True, help="the exported founding/ directory")
    parser.add_argument("--inventory", required=True, help="the exported inventory")
    parser.add_argument("--genesis", required=True, help="the independently known target ID")
    parser.add_argument("--revision", required=True, help="the independently known source revision")
    parser.add_argument("--tag", required=True, help="the release tag carrying the pair")
    parser.add_argument("--replaced", action="append", default=[], help="an earlier Genesis ID")
    parser.add_argument("--out", required=True, help="a new directory for the two assets")
    parser.add_argument(
        "--record",
        default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "replaced-networks.json"),
    )
    args = parser.parse_args(argv)

    for label, value in [("genesis", args.genesis), ("revision", args.revision)] + [
        ("replaced", value) for value in args.replaced
    ]:
        if not HEX.match(value):
            raise Refused(f"{label} is not a full 64-digit lowercase hex ID: {value!r}")
    if not TAG.match(args.tag):
        raise Refused(f"tag is not v<major>.<minor>.<patch>: {args.tag!r}")
    if not args.replaced:
        raise Refused("name at least one replaced Genesis ID")
    if len(set(args.replaced)) != len(args.replaced):
        raise Refused("a replaced Genesis ID repeats")
    if args.genesis in args.replaced:
        raise Refused("the target Genesis ID cannot replace itself")
    if os.path.basename(os.path.normpath(args.bundle)) != "founding":
        raise Refused("the bundle directory is named founding")

    # The existing offline verifier recomputes every pin from the bundle.
    verified = subprocess.run(
        [
            args.verifier,
            "verify",
            "--bundle",
            args.bundle,
            "--inventory",
            args.inventory,
            "--genesis",
            args.genesis,
            "--revision",
            args.revision,
        ],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        check=False,
    )
    sys.stderr.write(verified.stdout)
    if verified.returncode != 0:
        sys.stderr.write(verified.stderr)
        raise Refused("the offline verifier refused the bundle")
    # The record replaces earlier networks with network 1 only.
    networks = [line[len("network ") :] for line in verified.stdout.splitlines() if line.startswith("network ")]
    if networks != ["1"]:
        raise Refused("the verified export is not on network 1")

    with open(args.inventory, "rb") as file:
        inventory_raw = file.read(MAX_INVENTORY_BYTES + 1)
    if len(inventory_raw) > MAX_INVENTORY_BYTES:
        raise Refused("the inventory exceeds 64 MiB")
    inventory = json.loads(inventory_raw)
    if inventory.get("genesis") != args.genesis or inventory.get("source_revision") != args.revision:
        raise Refused("the inventory names another genesis or source revision")
    names = [entry["name"] for entry in inventory["files"]]
    if tree(args.bundle) != names:
        raise Refused("the bundle members differ from the inventory")

    os.mkdir(args.out, 0o755)
    bundle_out = os.path.join(args.out, BUNDLE_ASSET)
    inventory_out = os.path.join(args.out, INVENTORY_ASSET)
    write_archive(args.bundle, inventory, bundle_out)
    with create_new(inventory_out) as file:
        file.write(inventory_raw)
        file.flush()
        os.fsync(file.fileno())

    bundle_bytes, bundle_sha256 = sha256_file(bundle_out)
    inventory_bytes, inventory_sha256 = sha256_file(inventory_out)
    if inventory_bytes != len(inventory_raw):
        raise Refused("the inventory copy changed")
    record = {
        "version": 1,
        "network": 1,
        "tag": args.tag,
        "source_revision": args.revision,
        "genesis": args.genesis,
        "bundle_bytes": bundle_bytes,
        "bundle_sha256": bundle_sha256,
        "inventory_bytes": inventory_bytes,
        "inventory_sha256": inventory_sha256,
        "replaced": args.replaced,
    }
    temporary = args.record + ".tmp"
    with create_new(temporary) as file:
        file.write((json.dumps(record, indent=2) + "\n").encode("utf-8"))
        file.flush()
        os.fsync(file.fileno())
    os.replace(temporary, args.record)
    print(f"{BUNDLE_ASSET} {bundle_bytes} {bundle_sha256}")
    print(f"{INVENTORY_ASSET} {inventory_bytes} {inventory_sha256}")
    print(f"record {args.record}")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except Refused as refusal:
        sys.stderr.write(f"refused: {refusal}\n")
        sys.exit(2)
