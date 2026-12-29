# Commitment column fixtures

`recipe.py` spells out a deterministic synthetic panel: a stored selection whose
bucket ordinals differ from the draw `i`, the generated bands of a frozen
schedule, and endpoint values, checks and histories that are functions of the
endpoint index and position only, so adjacent comparisons share byte-identical
endpoints. It uses the standard library only.

`columns.txt` holds what the Python reference row scanner
(`nacre_ref.node_rows.scan_items`) derives from these panels on an isolated
test layout: the item count, a BLAKE3 digest of the exact item list under the
unregistered fixture context `nacre/v1/r13-list`, the ordered item root, and
for each comparison its offsets and both Scores IDs. The Rust suite
(`crates/nacre-order/src/node/tests/suite/commitments.rs`) rebuilds the same bytes
independently and requires its streaming scanner to agree on every field.

| Case | Layout |
|---|---|
| legacy | Policy 0 narrow rows, two comparisons, draw `51 00…00`, models from `80 00…00` |
| migration | Policy 1 wide rows on R = 1544, sole comparison 0, draw `52 00…00`, models from `90 00…00` |
| launch | Scale 1, 32 enabled families with retrieval at family 3, R = 2104, three comparisons |
| raised | Scale 2, families 0, 3 and 31 at levels 7, 2 and 0, R = 1736, two comparisons |

Regenerate with `NACRE_COLUMNS_WRITE=1` and check with
`python -m unittest discover -s tests -p test_node_commitments.py` from
`reference/py` with `PYTHONPATH=../..` and the pinned interpreter.
