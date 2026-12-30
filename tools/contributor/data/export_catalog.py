#!/usr/bin/env python3
"""Export exam Documents as JSON lines for prepare.py --catalog.

DIR is a founding bundle or a node data directory. The Documents are catalog
objects, read where the node reads its definition: DIR/initial-inputs/objects
in a data directory the node provisioned, else DIR/objects (a founding bundle
or a data directory with its inputs at the top). The node's local-objects
folder holds per-caller copies of other objects, not the catalog. When that
folder is missing or holds no exam Document, there is nothing to export: the
command says so on stderr, leaves --out as it was and exits 0. An invalid
typed Document fails the export and also leaves --out as it was.
"""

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


INITIAL_INPUTS = "initial-inputs"


class NothingToExport(Exception):
    pass


def objects_dir(root):
    """The catalog objects folder of ROOT, as the node finds its definition."""
    inputs = root / INITIAL_INPUTS
    return (inputs if inputs.is_dir() else root) / "objects"


def documents(root):
    """Read both digest filenames and typed filenames used for local staging."""
    seen = set()
    limit = CATALOG_BYTES[DOCUMENT]
    folder = objects_dir(root)
    if not folder.is_dir():
        raise NothingToExport(f"{root} has no catalog objects folder ({folder.relative_to(root)})")
    for path in sorted(folder.iterdir()):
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
        raise NothingToExport(f"no exam Document in {folder}")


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
    except NothingToExport as error:
        print(f"export_catalog: nothing to export: {error}; {args.out} is left as it was", file=sys.stderr)
    except (OSError, ValueError) as error:
        parser.exit(1, f"export_catalog: {error}\n")
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
