# Landing inputs

The fixture source baseline is `e5eaad86`. The isolated Rules proposal uses the prepared tiny selectors and enables family 0 while holding off the other 31 families. The Python tests build parent-first archives with mined headers, bodies, detached payloads and typed staging inputs. A fresh follower audits every row using those bytes and an authenticated starting checkpoint. The tests use the pinned RandomX engine, stored catalog and notation tokenizer. The tiny delay uses four segments of 32 steps.

| Case | Starting conditions and check |
| --- | --- |
| Zero bond | Prepared test checkpoint with a locked Rules proposal. Mine activation and an empty landing and a signed one-edit sibling. The active Plan starts at scale zero. The live target falls from 17,180 to 8,590 between registration and landing. |
| Funded | Test checkpoint with inherited score exponent 1 and scale 1. Mine a grant, enroll two authors and land both signed edits. Rebuild a one-edit sibling after omitting the first accepted edit. One enabled short family adds 16 jobs to each comparison. |
| View | Use the same inherited capacity scenario. Mine a seal and opening, fork at the end of registration and test both Views. With a fixed seed the generated coordinates agree and the Draw IDs differ. |
| Migration | Locked test checkpoints. Mine comparison zero for an equivalent widened model and for a quality loss, using the predecessor base Pool and a zero-scale schedule. Verify the successor is installed only on the passing branch. |
| Simulated retrieval | All 32 families enabled at scale 1, with unchanged stored scores. With 32, 33 and 34 retrieval wins, the third and fourth fields give the exact standard error and minimum gain. The fifth field gives the admission decision. These arithmetic cases have no mined header. |

`zero-bond/` and `funded/` contain selected wire inputs for the Rust test. `SHA256SUMS` pins the inputs and expected results. The borrowed work key is the public ID of the earlier epoch ancestor. The stored ordinals accompany the Draw receipt because the wire receipt carries draw indices only. The Rust test checks v7 framing, work on the draw and landing headers, ancestry linkage, delay, registration and package roots, and scans the complete item list against the expected Scores IDs.

Run `test_node_landings.py` via unittest discovery from `reference/py` with `PYTHONPATH=../..` and the pinned interpreter. Set `NACRE_RANDOMX_LIB` to the built reference library and `NACRE_TEXT_TOKENIZER_DIR` to the pinned tokenizer directory. To export the mined wire inputs again, set `NACRE_T2_WRITE_WIRE` to an output directory.
