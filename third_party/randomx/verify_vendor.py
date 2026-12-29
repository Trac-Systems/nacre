#!/usr/bin/env python3
"""Verify the vendored RandomX files, optionally against a local upstream clone."""

import argparse
import hashlib
import io
from pathlib import Path
import subprocess
import tarfile


TAG = "v2.0.1"
COMMIT = "aaafe71322df6602c21a5c72937ac284724ae561"
ROOT = Path(__file__).resolve().parent


def verify(upstream):
    files = {"LICENSE", "README.md"}
    files.update(
        p.relative_to(ROOT).as_posix()
        for p in (ROOT / "src").rglob("*")
        if not p.is_dir() or p.is_symlink()
    )
    manifest = {}
    for line in (ROOT / "SHA256SUMS").read_text(encoding="ascii").splitlines():
        digest, name = line.split("  ", 1)
        if name in manifest:
            raise ValueError(f"duplicate manifest entry: {name}")
        manifest[name] = digest
    if files != manifest.keys():
        raise ValueError(f"vendor paths and manifest differ: {sorted(files ^ manifest.keys())}")
    for name in sorted(files):
        path = ROOT / name
        if path.is_symlink() or hashlib.sha256(path.read_bytes()).hexdigest() != manifest[name]:
            raise ValueError(f"SHA256 mismatch or symlink: {name}")

    if upstream is not None:
        git = ["git", "-C", str(upstream)]
        pin = subprocess.check_output(git + ["rev-parse", "--verify", f"{TAG}^{{commit}}"])
        if pin.decode("ascii").strip() != COMMIT:
            raise ValueError(f"{TAG} does not resolve to {COMMIT}")
        data = subprocess.check_output(git + ["archive", COMMIT, "src", "LICENSE", "README.md"])
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as archive:
            tagged = {member.name: member for member in archive if not member.isdir()}
            if files != tagged.keys():
                raise ValueError(f"vendor and tag paths differ: {sorted(files ^ tagged.keys())}")
            for name in sorted(files):
                member = tagged[name]
                if not member.isfile() or archive.extractfile(member).read() != (ROOT / name).read_bytes():
                    raise ValueError(f"vendor differs from {TAG}: {name}")
    print(f"Verified {len(files)} RandomX files" + (f" against {TAG}" if upstream else ""))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("upstream", type=Path, nargs="?", help="local upstream Git clone")
    args = parser.parse_args()
    try:
        verify(args.upstream)
    except (OSError, ValueError, tarfile.TarError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    main()
