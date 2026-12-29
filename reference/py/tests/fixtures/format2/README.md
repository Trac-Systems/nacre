# Format-2 Python and Rust conformance fixtures

These are isolated 01–04 vectors. The release IDs use synthetic block IDs and the models serve as test input only.

The initial model uses format 2, profile 0 and the smallest allowed dimensions. Every MoE has eight enabled slots. The main layer 3 slots are 0–5, 256 and 288. All other MoEs use slots 0–7. The only nonzero binary32 words in `before.manifest.nbe` are the leading unit in each of `embed_tokens.weight`, `norm.weight` and `lm_head.weight`. Both vocabulary words are in tile 0 and share one digest. To synthesize either of the two distinct input fields, use the four little-endian bytes `00 00 80 3f` followed by zeros up to 262144 bytes for the tile and 2048 bytes for the gain. All other fields use the implied positive-zero digest.

- `grow.*.nbe` grows global H from 512 to 768 with no LayerRef. Its ordinary Replace writes 1.0 to final norm coordinate 512. The 16 main and one MTP local h values remain 512.
- `allocate.*.nbe` applies Change 1 to main layer 3, inserting disabled slot 255 before rows 256 and 288. The ordinary Replace writes 0.125 to final norm coordinate 0. The stable router choices still end in slots 256 and 288.
- Both payloads use kind Add and the same Script recipe. Method `format2-vector`, optimizer `none`, builder `fz-mr-fixture`, zero seed and empty probes, data and settings reproduce the bytes.
- The source and target Release objects use network 4, fork 0, heights 0 through 2 and block IDs made by repeating the height byte 32 times. Patch objects include the entire target manifest and one missing digest. The companion Chunk object for each patch starts with format 1.
- The four scorer files contain 03 Vectors with the manifest digest, Case, ordered probes and Answer. The generation vector uses a 32-byte zero seed. `index.json` records IDs and declared edit charges for independent comparison.

The historical payloads and declarations above use nested version 1. The `d21.*` edit fixtures use payload and declaration version 2. Production retains Manifest and Patch 2, and tiny retains Manifest and Patch 1.

- `prepare` starts from `before.manifest.nbe` and places nonzero words at the head, packed KDA channel, MTP half and slot-256 router row.
- `batch` starts from `prepare`. It composes 19 neutral growth steps across all Grow axes and three activations. It copies from the initialized norm coordinate that the same payload replaces. The layer map gives bypass flags and numeric slot bindings, including MTP. `release` removes both newly enabled slots in one edit.
- `rebase` signs at the original anchor and applies to `prepare` as a later live parent. It adds 0.25 to the live head value 0.5 with rank 65 at capacity exponent one. Its Recipe v1 carries the digest of `d21.recipe-log.nbe`. The two loss vectors bind the live before/after models. The generation vector binds the exact seeded IDs.
- Each transition has a forward and reverse Patch. `d21.field.<digest>.nbe` contains Chunk v1 for each listed difference. `d21.index.json` records stable hashes, missing digests, exact charges and the separate prices for production and checks.
- The fixture log index links an ordered branch and leaf with the `recipe-input` digest. The method controls those private encodings. `strict` removes consent from the signed rebase. `late-structure` places Grow after a Replace. `guard` records a failed generation and a forged history with the same terminal harness failure but an invalid first ID. The index also gives symbolic whole-model replacement and check costs for start, 10B and 320B.
- `tiny` widens its first dense block to 1,048,592 and writes one gain. Its H, h and attention sizes stay fixed, and the historical selector rejects the wider layout.

Regenerate from the repository root with the reference Python environment that `NACRE_TEST_PYTHON` names.

```sh
"${NACRE_TEST_PYTHON:?set NACRE_TEST_PYTHON to the reference Python}" -m reference.py.tests.fixtures.format2.generate
```
