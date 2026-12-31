#!/usr/bin/env python3
"""Encode UTF-8 text with the pinned tokenizer into flat u32 LE IDs.

  tokens.py --tokenizer DIR OUT.u32 DOC.txt [DOC.txt ...]

Plain documents use the encoder directly. This trainer utility appends
end-of-text 154820 after each input document.
"""
import argparse
import array
import hashlib
from pathlib import Path
import sys

PINNED = "19e773648cb4e65de8660ea6365e10acca112d42a854923df93db4a6f333a82d"
ARTIFACTS = (
    ("tokenizer.json", 20217442, PINNED),
    ("tokenizer_config.json", 761, "98b1271574f41abf89427ae2dda030d94dc9478f0edc5a8bd240db213c6fd5fc"),
    ("chat_template.jinja", 10950, "0c4099f3382d6c92700dfb99725025360966fd73032f0ecf32377c0d9e6309c5"),
)
END_OF_TEXT = 154820


def load_tokenizer(directory, verify_all=False):
    encoder = None
    for name, length, digest in ARTIFACTS if verify_all else ARTIFACTS[:1]:
        with (Path(directory) / name).open("rb") as handle:
            raw = handle.read(length + 1)
        if len(raw) != length or hashlib.sha256(raw).hexdigest() != digest:
            raise ValueError(f"{name} does not match the pinned tokenizer artifact")
        if name == "tokenizer.json":
            encoder = raw
    from tokenizers import Tokenizer
    model = Tokenizer.from_str(encoder.decode("utf-8"))
    return lambda text: model.encode(text, add_special_tokens=False).ids


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--tokenizer", required=True, help="folder with the pinned tokenizer.json")
    parser.add_argument("out")
    parser.add_argument("documents", nargs="+")
    args = parser.parse_args()
    try:
        encode = load_tokenizer(args.tokenizer)
        ids = array.array("I")
        for document in args.documents:
            ids.extend(encode(Path(document).read_bytes().decode("utf-8")))
            ids.append(END_OF_TEXT)
        if sys.byteorder != "little":
            ids.byteswap()
        Path(args.out).write_bytes(ids.tobytes())
    except (OSError, ValueError) as error:
        parser.exit(1, f"tokens: {error}\n")
    print(f"{len(ids)} tokens from {len(args.documents)} documents -> {args.out}")


if __name__ == "__main__":
    main()
