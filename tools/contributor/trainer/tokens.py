#!/usr/bin/env python3
"""Encode UTF-8 text documents into a trainer token file (flat u32 LE IDs).

  tokens.py --tokenizer DIR OUT.u32 DOC.txt [DOC.txt ...]

Uses the pinned tokenizer.json (spec 01: plain documents use the encoder directly,
no added special tokens) and joins documents with end-of-text 154820. Checks the
tokenizer file against its pinned SHA-256 before use.
"""
import argparse
import hashlib
import os
import sys

import numpy as np

PINNED = "19e773648cb4e65de8660ea6365e10acca112d42a854923df93db4a6f333a82d"
END_OF_TEXT = 154820


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--tokenizer", required=True, help="folder with the pinned tokenizer.json")
    parser.add_argument("out")
    parser.add_argument("documents", nargs="+")
    args = parser.parse_args()
    path = os.path.join(args.tokenizer, "tokenizer.json")
    with open(path, "rb") as f:
        raw = f.read()
    if hashlib.sha256(raw).hexdigest() != PINNED:
        sys.exit("tokenizer.json does not match the pinned SHA-256")
    from tokenizers import Tokenizer

    tokenizer = Tokenizer.from_str(raw.decode())
    ids = []
    for document in args.documents:
        with open(document, "rb") as f:
            text = f.read().decode("utf-8")  # strict
        ids.extend(tokenizer.encode(text, add_special_tokens=False).ids)
        ids.append(END_OF_TEXT)
    np.asarray(ids, dtype="<u4").tofile(args.out)
    print(f"{len(ids)} tokens from {len(args.documents)} documents -> {args.out}")


if __name__ == "__main__":
    main()
