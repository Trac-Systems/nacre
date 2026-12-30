# Policy 1 arithmetic vectors

Source revision `78ac284` on `freeze/dn-v2`. These cases use the isolated
fixture Pool, its empty View, and the seed `000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f`.
The roster has IDs 0–31, generator version 1 and class 1 only for ID 3.
Each recipe specifies which IDs are enabled and the frozen Plan. Omitted
levels are zero. The test uses the fixture Pool and its original
stored draw rules. The arithmetic recipes supply verdict values without
claiming that a model emitted them. The demand clocks are simulated.

| Input | SHA-256 |
| --- | --- |
| [statistics.jsonl](statistics.jsonl) | `44896ca6a1195d0a4364ce4ddff851f7d7c8db295ad7274b6ca4e294cd6b84b5` |
| [settlement.json](settlement.json) | `15f6c1eb31b5ea922a580b25dffc0af15ccdd5a52d81b0fb6a637ad96a9acb0e` |

## Row expansion

All rows are present in every recipe. Use the fixed 25 stored quotas
`300, 200, 120, 120, 100, 100, 60, 64, 48, 48, 48, 48, 48, 48, 48, 48, 64, 4, 4, 4, 4, 4, 4, 4, 4`.
Emit the stored rows in Draw order, using the Draw's selected entry
ordinals. Each `stored` entry is
`[kind, first_within_kind, length, [baseline_value, checks], [child_value, checks]]`.
Every untouched row has both values and all of its checks zero. Kinds
9, 15 and 16 have 1, 1 and 2 checks per endpoint respectively.

For `outcomes`, an entry `[id, level, W, Lb, H]` sets the wins, losses
and success ties in one band. Emit them in that order followed by failure
ties. Empty bands on the Plan have no rows. Nonempty unlisted bands have
only failure ties. Each band is in ascending `(id, level)` order after
position 1543. Its size is `16r` or `64r` for one band per family, or half
that for each of two bands. Ordinals start from zero in each band. A
success is 4,294,967,296 and a failure is zero.

## Expected fields

All tick values are exact integers. The literals were calculated from
spec 04, 05, 06 and 07 using integer numerators and denominators, and
without Python reference arithmetic.

- `loss`, `behavior`, `base`, `weighted_successes` and `endpoints` are ordered
  baseline then child. `base` is the unrounded stored numerator `2048L+1000B`.
- `guards` holds `[kind, column, before_sum, after_sum, pass]`, using column
  zero for the score and higher columns for checks. Omitted entries
  have two zero sums and pass. `stored_variance` holds
  `[kind, numerator, divisor, ceiling]`. Omitted terms have a zero
  numerator and ceiling, with divisor `(quota−1)w²`.
- `bands` holds `[id, level, n, W, Lb, H, failure_ties, numerator, divisor,
  ceiling, veto_pass]` for every nonempty band. `weight_divisor` is
  `16M×64r`. At zero scale the expected value is zero and endpoint
  arithmetic uses the stored denominator.
- `variance_total` adds the separate ceilings. `ceiling_of_exact_sum`
  supplies the corresponding comparison value before separate rounding.
  `decision` is `[D, se, threshold, guards_pass, quality_pass]`.
- Each `edit` in the settlement file has a statistics recipe name, before
  size, after size, old minimum, credit, claimed gain and expected error
  stage. A null stage denotes admission. `aggregate` gives the total and
  expected error stage at demand 17180.

For example, the one-win short band at scale 1 has `Q=32768` and
`V=16(1)−1²=15`. Its ceiling is exactly 274,877,906,944.
The resulting `se=524288` and `D=524288` give threshold 4,198,599.
The two 1,024-row strata each have their own ceiling even where their
inputs are identical. In the Peak split, total gain 6,488,064 and author
pool 4,375,000,000 give floors 2,916,666,666 and 1,458,333,333.
The first author has the larger remainder and receives the final unit.

`credit-quality-negative-se2` combines the uniform loss in row 154 with
the zero-net deviations in row 149. The endpoint ticks are 64 and 63.
The sole nonzero variance ceiling is 3, giving se=2 and threshold 4311.
All guards pass. Credit 5000 and gain 4999 reject at `quality gain`.

`test_node_arithmetic_vectors.py` additionally builds a separate checked panel with
the production Python family engine, including a real two-release
prefix. No generated prompts, checker inputs, histories or signed
blocks are persisted by these arithmetic recipes.

## Fixture Draw IDs

| Plan context | Draw ID |
| --- | --- |
| Full roster, zero scale | `6d4c6ecd7522dec91860de1c4316144148220c33b7db9a9476e07cc6d7f92895` |
| Full roster, scale 1, all levels zero | `60bd34c9ed99773a214e593c770b5bc7c7234a6f1145b55dfbe87f40c568c779` |
| Full roster, scale 128, family 0 at level 5 | `c8423a90edd86224639841b8d13fd39bfb1fa906f75c33513d37099e3026b84e` |
| Family 0 enabled, scale 1, level zero | `1e87646ad5a18b32e4909451ddf540d3609bd28adcf071abdfaddcf7f8bc86e1` |

## Peak prefix settlement recipe

Use `peak-retrieval-33` then `peak-loss-after-33`. The middle score
column is byte-identical across the join. The two comparisons use distinct
model IDs for M[0], M[1] and M[2], and fixture commitment IDs in the
order supplied by the settlement recipe. Both edits tag the same bounty
at its inclusive opening deadline (height 12960). The expected records
bind position 0 to M[0]→M[1] and position 1 to M[1]→M[2]. The amount and
cost contract are the same for both edits. A third tag fails.

At the anchor, bit 0 belongs to proposal A and bit 1 belongs to B. At the
landing, bit 0 still belongs to A and bit 1 belongs to C. Set bit 0 on the
first edit and use a zero mask on the second. Expected proposal totals
are A=(4325376, 6488064) and C=(0, 6488064), in numerator/denominator
order. Setting bit 1 on the second edit is a late `signals` error with
no published facts, tags or awards. The total new issuance is 5000100000
and all three awards mature at height 13060. The private settlement
retry produces identical leaves and ledger root. Mined policy 1
reversal needs the active replay settlement handoff.
