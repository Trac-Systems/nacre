# Wire fixtures

These recipes apply to the isolated test network with numeric network ID 4 at
integration revision `78ac284`. The four Parameters IDs come from the D24CODE-A
handoff. The other pins are SHA-256 checksums of the independently framed
inputs. The published network paths and their pinned fixtures are separate.

`recipe.py` spells out the field order, integer widths, list counts and hash
preimages from 00, 05, 06 and 10 using the Python standard library. The caller
supplies domain-separated BLAKE3 and, for the stored draw recipes, the existing
synthetic catalog's entries. The recipe runs an ordinary permutation to
reconstruct the stored selections and uses a level-by-level ordered Merkle
tree. `pins.json` contains literal empty bodies and LEB128 counts, the
format tables, and digests for the larger recipes. The two three-comparison
row lists use synthetic score columns to test framing and binding. Generated
history replay uses the configured local tokenizer and the generated-family implementation
in memory.

| Fixture | Recipe input |
|---|---|
| Draw 1 | Seed `00..1f`, legacy base catalog, empty View |
| Pool 3 | Same stored catalog, 32 enabled entries, retrieval at family 3 |
| Draw 2 | Seed `00..1f`, empty View on Pool 3, scale 1, all levels zero |
| Scores 1 and 2 | Baseline column of the first comparison, model ID `80 00…00` |
| Narrow and wide item lists | Three consecutive comparisons with model IDs `80 00…00` through `83 00…00` |
| Logical limits | A 304-byte synthetic Pool 2 prefix, a virtual read above `2^63`, and integer arithmetic for the u64 row-count limits |
| [Active proofs](active-proof-inputs.json) | One mined test Header 7, a SignedTx 2, its receipt, and singleton inclusion paths for TxProof 3 and ReceiptProof 3. Ancestry 7 contains that same header. V1 pins each completed wire and verifies the active settlement proofs with the P19 Python reader. |

Run `python -m unittest discover -s tests -p test_node_wire_vectors.py` from
`reference/py` with the pinned interpreter and environment.

`reader-vectors.txt` is the small shared reader fixture. Each line contains
a case name and its exact bytes in hexadecimal. The Python suite regenerates
the records using `reader_vectors` in `recipe.py` and checks the four table IDs
against `pins.json`. Both suites use the same header and row bytes. The
root examples use independent lists of raw IDs or receipt and part bytes.
The three-leaf item tree deliberately mixes result versions to exercise
odd-tail promotion in the generic Merkle codec.
