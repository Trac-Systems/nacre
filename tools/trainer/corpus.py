"""Generate fresh problem bodies with the public genesis catalog generator.

The test network genesis catalog was built by `nacre_ref.catalog.Catalog` with the
generator `t1-symbols-v1`: for kind k and index i the key is
SEED + u8(k) + u32(i), expanded by BLAKE3 in derive-key mode under
"nacre/v1/t1-symbols". Loss kinds 0..6 map those bytes to symbols; kinds
7..16 go through `graded(k, r)` and 17..24 through `guard(k, r)`.

This script reruns exactly that algorithm, importing `graded` and `guard`
from the reference package, with a different 32-byte seed. `--seed catalog`
uses the catalog's own SEED so the Rust test can check that the output
reproduces every genesis catalog body. Any other name gives a fresh,
disjoint catalog: seed = BLAKE3("nacre/train3/" + name).

Output, little-endian: b"T3G1", u32 record count, then per record
u8 kind, u32 index, u32 length and the bytes (the symbol IDs for k < 7,
the Graded or Guard NBE body otherwise). Kind 24 (8192-ID prompts) is
skipped unless --with-24.

Run: <venv>/bin/python3 -I tools/trainer/corpus.py --seed train-0 --out FILE
"""
import argparse
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "reference" / "py"))

from blake3 import blake3  # noqa: E402
from nacre_ref.catalog import QUOTAS, SEED, graded, guard  # noqa: E402
from nacre_ref.nbe import u8, u32  # noqa: E402


def seed_bytes(name):
    if name == "catalog":
        return SEED
    return blake3(b"nacre/train3/" + name.encode()).digest()


def bodies(seed, with_24):
    # Mirrors the loop in nacre_ref.catalog.Catalog.__init__.
    for k, quota in enumerate(QUOTAS):
        if k == 24 and not with_24:
            continue
        for index in range(quota + 1):
            key = seed + u8(k) + u32(index)
            n = (2048 if k == 6 else 160) + 7 if k < 7 else (8192 if k == 24 else 32)
            r = blake3(key, derive_key_context="nacre/v1/t1-symbols").digest(length=n)
            if k < 7:
                data = bytes(x // 64 if x < 128 else 2 + x % 13 for x in r)
            else:
                data = graded(k, r) if k < 17 else guard(k, r)
            yield k, index, data


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seed", required=True)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--with-24", action="store_true")
    args = parser.parse_args()
    records = list(bodies(seed_bytes(args.seed), args.with_24))
    out = bytearray(b"T3G1" + struct.pack("<I", len(records)))
    for k, index, data in records:
        out += struct.pack("<BII", k, index, len(data)) + data
    args.out.write_bytes(out)
    print(f"{args.seed}: {len(records)} bodies, {len(out)} bytes -> {args.out}")


if __name__ == "__main__":
    main()
