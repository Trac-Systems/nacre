#!/usr/bin/env python3
"""Export exam Documents from DIR/objects as JSON lines for prepare.py --catalog."""

import argparse
import json
from pathlib import Path
import re
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "reference" / "py"))

from nacre_ref.founding_check import CATALOG_BYTES, H, KINDS, Reader, TAGS, V

DOCUMENT = KINDS["Document"]
OBJECT_NAME = re.compile(rf"({DOCUMENT}-)?([0-9a-f]{{64}})")


def document_reader(raw, limit):
    reader = Reader(raw, limit)
    reader.version()
    reader.items(lambda: reader.take(32), 4096, 32, True)
    reader.take(32)  # Rendered Blob ID.
    return reader


def documents(root):
    """Read both digest filenames and typed filenames used for local staging."""
    seen = set()
    limit = CATALOG_BYTES[DOCUMENT]
    for path in sorted((root / "objects").iterdir()):
        match = OBJECT_NAME.fullmatch(path.name)
        if match is None or not path.is_file():
            continue
        typed, ident = match.groups()
        with path.open("rb") as handle:
            raw = handle.read(limit + 1)
        try:
            reader = document_reader(raw, limit)
            count = reader.count(1 << 21, 4)
            if count == 0 or reader.pos + 4 * count != reader.end:
                raise ValueError("invalid Document length")
        except ValueError as error:
            if typed:
                raise ValueError(f"{path.name}: invalid Document object") from error
            continue
        if H(TAGS[DOCUMENT], raw).hex() != ident:
            if typed:
                raise ValueError(f"{path.name}: invalid Document object ID")
            continue
        if ident in seen:
            continue
        tokens = [reader.uint(4) for _ in range(count)]
        if any(token >= V for token in tokens):
            raise ValueError(f"{path.name}: invalid Document tokens")
        seen.add(ident)
        yield {"id": ident, "tokens": tokens}
    if not seen:
        raise ValueError("no exam Documents found in the objects directory")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path, help="founding bundle or node data directory")
    parser.add_argument("--out", type=Path, required=True, help="output JSON lines file")
    args = parser.parse_args(argv)
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=args.out.parent,
                                         delete=False) as handle:
            temporary = Path(handle.name)
            for record in documents(args.directory):
                handle.write(json.dumps(record, separators=(",", ":")) + "\n")
        temporary.replace(args.out)
    except (OSError, ValueError) as error:
        parser.exit(1, f"export_catalog: {error}\n")
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
