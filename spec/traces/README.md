# Prepared answer-credit nacre-tiny replay fixtures

These four files describe two histories on the private `NT1` network. Genesis starts at
1,800,000,000,000 ms with an empty ledger. Replay `00-genesis.json`, `01.json` and `02.json`
in order for the main history. Replay `00-genesis.json` and `01-retry.json` for the alternate
history. Both branches share heights 1–17. The alternate branch has no improvement at height 18
and makes its first improvement at height 36 after registrations reopen.

| File | Work heights and trial outcome | Closing supply with test pay |
|---|---|---:|
| [00-genesis.json](00-genesis.json) | 0, empty ledger | 0 |
| [01.json](01.json) | 1–18, first improvement at 18 | 2,185,802 |
| [02.json](02.json) | 19–36, second improvement at 36 | 4,757,406 |
| [01-retry.json](01-retry.json) | 1–36, diverges at 18, first improvement at 36 | 3,985,802 |

There are no fees or burns in these histories. Every improvement uses one comparison of 1,544
ordered results. The traces also include changed ledger leaves and balance proofs, branch and
rollback cases, and rejected variants of the improvement blocks.

[SOURCE_REVISION](SOURCE_REVISION) records the source revision of the 17 specification documents,
the founding document and the 16 definition files (10 §2).
[SHA256SUMS](SHA256SUMS) records the digest of each JSON file.

Read `objects` by `(type, id)` from the selected branch and its ancestors. Each `nbe` field contains
hexadecimal bytes. Where present, `prefix` supplies bytes prepended for the record ID and `skip`
identifies wire framing omitted from that ID. A `t1/` tag identifies an embedded fixture value.

All keys, work, chains and vectors here are test-only. Keep them out of training, public catalogs,
public pools and live networks.
