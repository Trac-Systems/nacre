"""The checked exam catalog binding the preparer and the node's review read.

`write_binding` produces the private `DATA/contributor/exam-catalog.json`
that `export_catalog.py` requires, from the installed genesis and the
checked point. `read_export` reads the Document IDs of a fresh export, and
`review_catalog` forms the object the node compares with its own active
catalog when it verifies a reviewed build.
"""

import json
import os
import struct

from . import store

GENESIS_BYTES = 274
# The 01 tokenizer pin (the same value the preparer and the node check).
TOKENIZER_ID = "f3f6ed0c91b5c129ec31d3541d758f19cd694a0e473a8eeff9c3ec1aed82c1dd"
EXPORT_BYTES = 1 << 30


def definition_root(data):
    installed = os.path.join(data, "initial-inputs")
    return installed if os.path.lexists(installed) else data


def genesis(data):
    """(network, fork, base Pool ID) of the installed genesis."""
    with open(os.path.join(definition_root(data), "genesis.nbe"), "rb") as handle:
        raw = handle.read(GENESIS_BYTES + 1)
    if len(raw) != GENESIS_BYTES or raw[:2] != b"\x01\x00":
        raise ValueError("the installed genesis has an unexpected encoding")
    network, fork = struct.unpack_from("<II", raw, 2)
    pool = raw[2 + 4 + 4 + 8 + 5 * 32:][:32]
    return network, fork, pool.hex()


def rules(data):
    """The rules digest of the installed genesis (third of its five hashes).

    No standalone read reports the rules of a later header, so after an
    activation the node's own review check refuses this digest."""
    with open(os.path.join(definition_root(data), "genesis.nbe"), "rb") as handle:
        raw = handle.read(GENESIS_BYTES + 1)
    if len(raw) != GENESIS_BYTES or raw[:2] != b"\x01\x00":
        raise ValueError("the installed genesis has an unexpected encoding")
    return raw[18 + 2 * 32:18 + 3 * 32].hex()


def write_binding(data, head, additional=()):
    """Write the checked catalog binding for the point HEAD.

    The base Pool comes from the installed genesis. ADDITIONAL lists the
    active exam Documents beyond it; the node itself rechecks the complete
    set before any reviewed build, so an incomplete list fails closed."""
    network, fork, pool = genesis(data)
    if network != head["network"] or fork != 0:
        raise ValueError("the checked point is on a different network than the installed genesis")
    binding = {"version": 1, "network": head["network"], "fork": head["fork"], "pool": pool,
               "tokenizer": TOKENIZER_ID, "additional_documents": sorted(set(additional))}
    contributor = os.path.join(data, "contributor")
    os.makedirs(contributor, mode=0o700, exist_ok=True)
    store.write_atomic(os.path.join(contributor, "exam-catalog.json"),
                       json.dumps(binding, sort_keys=True, separators=(",", ":")).encode())
    return binding


def read_export(path):
    """The binding and sorted Document IDs of a checked catalog export."""
    documents = []
    with open(path, "rb") as handle:
        header = json.loads(handle.readline(1 << 22))
        binding = header["catalog"]
        for line in handle:
            row = json.loads(line)
            documents.append(row["id"])
    if len(documents) != header["documents"] or not documents or len(set(documents)) != len(documents):
        raise ValueError("the catalog export lists an inconsistent Document inventory")
    return binding, sorted(documents)


def document_bytes(data, documents):
    """The stored size of the exam Documents the node rereads for a review."""
    folders = [os.path.join(definition_root(data), "objects"), os.path.join(data, "objects"),
               os.path.join(data, "contributor", "exam-objects")]
    total = 0
    for ident in documents:
        for folder in folders:
            path = os.path.join(folder, ident)
            if os.path.isfile(path):
                total += os.lstat(path).st_size
                break
        else:
            raise ValueError("an exam Document of the checked catalog is not installed")
    return total


def review_catalog(binding, documents, data):
    return {"network": binding["network"], "fork": binding["fork"], "pool": binding["pool"],
            "tokenizer": binding["tokenizer"], "documents": documents,
            "bytes": document_bytes(data, documents)}
