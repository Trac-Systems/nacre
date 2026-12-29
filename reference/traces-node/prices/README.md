# Node price vectors

[prices.json](prices.json) pins integer amounts from the inactive policy-1 draft. Each table lists its column order. `large` is the 320B uniform layout from spec 02. `wider_residual` is launch after H grows from 512 to 768 with the original local widths. The synthetic registries exercise size and path boundaries under local test pins.

## Arithmetic

For a visible position l, let p be l div 4 and s be 4 times min(512,p) plus l mod 4. Spec 03 gives the three coefficients of W(l). The layout rows record the constant term and the coefficients of p and s. At launch these are 210432096, 1120 and 4352. At 320B the eleven sparse layers contribute 4176 and 33792 each to the latter two terms. The local width gap at H=768 adds 794624 to the constant after the active parameter count increases by 39649792.

For the compact layout, the active count is 2521130. It includes a single 16-wide embedding row, the full vocabulary head, the final gain, 3158 common scalars per main layer, three linear layers at 1786 each, a sparse layer at 1376, dense FF at 2304 and three routed-layer allocations of 7116 each. Adding 64×154880, 65536×4 and 4×3×2×8² gives 12697130. The p and s coefficients are 36 and 64. For l from 1 through 5, p sums to 2 and s to 15. The prefix is 5×12697130+2×36+15×64=63486682.

Use J(n) as the sum of W(l) over all n positions. The pinned small sums include l=2051 through 2053, where s drops and rises again. At the maximum retrieval factor the context contains 1032192 input positions and 16128 outputs. For J(1048320), the position totals give 137371590720 for the sum of p and 2146432640 for the sum of s. Substitution gives 383797631334400 for launch.

Each generated endpoint adds both 134217728-factor charges. At r=1, 496 short jobs and 64 retrieval jobs add 1151009595785216 raw units to the launch stored panel. At r=8192 with level 7, each factor half contains 2031616 short jobs and 262144 retrieval jobs. This gives 291307520 factor units. The count cap is tested with virtual row spans that supply only the encoded list prefix.

## Bytes and checking

The slot charge adds 65536 Reveal bytes and a 56-byte fixed Accepted suffix to the scheduled maximum row bytes. For the one-unit equality fixture, a test-only roster of 56 short families yields 1036280 maximum row bytes. The local Reveal ceiling of 12240 makes the scheduled envelope exactly 1048576. The actual signed opening is shorter. The Improvement prefix, delay and row count are charged in BodyBase.

The private check rows charge one packed load per endpoint and independently tally the stored four strata and every nonempty outcome band. The dispute rows charge the full production load on each side. The compact filing vector separates the authentic first path of 2104 leaves, the signed transaction, the dispatch charge and the two write sets.

The partial comparison cases pin total page bytes across a comparison and the independent 21,005,184-byte attempt allowance from spec 12. The delivery vector prices seven distinct endpoints and applies the live parent denominator, including the retrieval-disabled schedule. The retained digest binds the minimal count followed by 2,104 maximum-width launch rows with zero scores and history IDs. This is a framing and I/O fixture with no score verdict.

The Rust and Python tests read the same JSON. Large row spans and 320B layouts use logical counts and layout metadata. The retained digest is exercised against a real file in both languages. The measured tests record actual reads, disk allocation and overlapping readers. Python also records heap usage and independently probes native scratch page residency. See the [Rust tests](../../../crates/nacre-order/src/node/tests/suite/price_vectors.rs), [Python tests](../../py/tests/test_node_price_vectors.py) and the worktree report for coverage.
