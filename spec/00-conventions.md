# 00 Conventions

Status: v8 (conditional exam profile inactive)

Every other spec file uses these rules. Where a file needs an exception, it says so.

## Conditional exam profile

The generated answer rules are a draft, disabled by default.
Unless explicitly marked, unchanged prescriptions, examples and
fixtures refer to the original profile. Apply 10's prepared column
only with its definition pins. Apply the policy 1 replacements only
on successful Rules activation, including at zero evidence scale.
Keep all unmodified rules. Select by authenticated origin for every
historical object. No inference from lengths, local performance,
software support or delivered capacity. New settings and calculations
are proposals. Pilot results remain to be measured.

Policy 2 is the separate [founding safety profile](16-safety.md).
Select it only with the complete genesis catalog in 10. Its rules
apply together from genesis, including the eight derived guards,
permanent tests, repair, settlement and protected release selection.
It has no answer Plan or paid generated bands. Interpret unqualified
earlier formats and examples under their original profiles.

## Words
- MUST, MUST NOT, SHOULD, MAY as in RFC 2119.
- **Block** means one 06 work block. Every block settles its transactions and may carry one improvement.
  **Height** counts blocks from genesis at 0. **Improvement ordinal** counts blocks carrying an accepted
  improvement on that branch, starting at 1. One improvement may contain several edits.
  Every checked non-genesis block issues 07 BlockPay. Only a regular improvement adds gross R.
  The work puzzle uses 06 RandomX. Work difficulty, 03 scoring work and 08 billed work are distinct.
- **Model version h** is the resulting model on that branch at h. It can repeat across heights.
  A **trial** binds a submission to a particular ancestor, registration window and exam (06).
  Successive windows overlap. A is the commitment anchor and P the immediate settlement parent.
  An **expected parent** specifies P's exact final model hash for an edit at position zero.
  The signed option leaves A unchanged and names no submission or future block.
- The **base** exam catalog is the 05 Pool. The regular draw uses a **View** of that base with the eligible
  openings for one trial. Transactions determine those additions.
- **Rule data** includes the base exam pool, guard suites, skill mix, behavior weights,
  reward table and parameter table. The 10 RuleSet binds format and algorithm versions,
  06 parameters and pinned work definition, 01 tokenizer, 03 scorer, 05 Pool (including policy and Suites) and the
  immutable 07 reward table. Changes require 10. Structured data have one owning codec.
  Never infer rule values from examples or local preferences.

## Numbers
- A numeric rule outside a parameter range is fixed for its definition unless marked for calibration
  before freeze. Worked examples and measurements do not set rules.
- Integers use exactly their stated width, little-endian (LE). `uN` is unsigned and `iN` is signed two's complement.
- Amounts are `u128` base units. 1 NACRE = 10^8 base units.
- The canonical model copy is IEEE-754 binary32. Applying
  an edit to it (spec 04) uses IEEE-754 basic operations (add, subtract, multiply; binary32 or binary64) in an order the
  spec fixes, round-to-nearest-even, no fused multiply-add, no flush-to-zero; a NaN or infinity anywhere makes the edit
  invalid. Nodes run these steps on the CPU through a software-float path or checked hardware operations that give the
  same bits. The 06 RandomX VM has its own pinned floating-point, rounding and wrap rules. Isolate that
  environment from edits. Consensus scoring, statistics, amounts and difficulty use integers or fixed point.
  Workbench, exporter and tool results enter consensus only as exact bytes.
- Fixed-point values use `Qm.n` (signed unless written `UQm.n`). In signed formats m includes
  the sign. Round fixed-point results to nearest, ties to even, unless the rule specifies otherwise.
- Division rounds toward zero unless the rule says otherwise. Check ranges and intermediate arithmetic before
  narrowing. Reject overflow unless saturation or modular arithmetic is explicitly required.

## Encoding (NBE, Nacre binary encoding)
- Fixed-size integers: little-endian, exact width.
- `varint` is minimal unsigned LEB128 for a u64. No more than ten bytes. A tenth byte must be 01
  (no continuation, no overflow, no redundant zero).
- `bytes` is one varint byte length followed by raw bytes. `string` is bytes containing valid UTF-8 already in
  NFC under Unicode 16.0.0, pinned in the 10 format catalog. Reject any other encoding or normalization.
  Text specified as raw bytes is unchanged.
- `list<T>` has one varint element count then the elements. In `list<T,N>`, `bytes<N>` and `string<N>`
  N is the inclusive maximum element count or, for strings and byte strings, maximum byte count.
  Enforce all type and enclosing limits. Check counts, products, offsets, input and aggregate lengths
  before allocating, advancing, indexing or converting to host sizes.
- `option<T>` is u8 0 for absent or u8 1 followed by T. `bool` is u8 0 or 1. Reject other values.
- Fixed arrays (`[T;N]` or `T[N]`) are N elements. Tuples, structs and cores concatenate listed fields in order,
  with no field names or padding. Enums use a u8 tag then the listed fields of that variant. Reject unknown tags.
  Reject reserved and disabled variants too, using the owner's unsupported response where specified.
  Enabling one requires a versioned definition by its owner,
  including bounds, validation, costs where applicable and conformance vectors. Consensus changes require 10.
- Every stand-alone record starts with exactly one declared u16 version (v, format or version, 1 unless the owning file explicitly specifies another value).
  Embedding retains exactly the listed fields including any explicit version. No implicit version or length on
  tuples, arrays, embedded records, hash preimages or raw fields. Reject unsupported versions and trailing bytes.
- No maps. Sets are lists strictly increasing by unsigned lexicographic comparison of complete element encodings
  (shorter prefix first). Reject duplicates wherever uniqueness is required. Sequences preserve declared order.
  Explicit numerical sequences such as slot IDs, counters, 08 lanes and nonces use integer order even across
  LE byte boundaries. Compare hashes as unsigned bytes unless a numerical interpretation is specified.

## Hashes

`H(tag,data) = BLAKE3_derive_key(context = "nacre/v1/" + tag, data)` with ASCII context, no terminator,
32-byte output. Hash exactly the designated NBE object, core, fixed tuple or raw preimage.
In H, an object or tuple argument denotes its NBE bytes once even if NBE is left implicit.
Raw inputs such as 02 chunk fields, 03 sample inputs, the Merkle inputs below and 08 lock preimages
have no additional length, tag or version. External SHA-256
file pins, SHA-256 lock kind 0, WebAuthn and wallet primitives use their named algorithms. SHA3/SHAKE
inside standardized primitives never redefine H. The 06 RandomX call takes the full header
bytes directly. Its result has no H tag and never replaces the block ID.

### Hash context registry

The following is the base H registry under the v1 prefix. Use the exact ASCII tag in
the first column. The named file owns the preimage. Other occurrences are
uses of that row. Encode each named type, core or tuple once under NBE,
including the owner's explicit u16 version only where declared. Raw inputs have no outer framing.
For a concatenation ‖ encode only the indicated components. An embedded
type keeps its owner's bounds and field order. Reserved VM rows cannot
authorize an object. The separate 09 wallet XOFs and signature contexts
are outside H. Only 09 assigns purposes to M. In these tuples v is 1:u16, v2 is 2:u16 and v6 is 6:u16.

| Tag | Owner | Preimage |
|---|---:|---|
| `merkle-leaf` | 00 | `raw item bytes per list` |
| `merkle-node` | 00 | `raw left:Hash ‖ right:Hash` |
| `merkle-empty` | 00 | `zero bytes` |
| `tokenizer` | 01 | `(v, profile:u8, files:[(length:u64,sha256:Hash);3])` |
| `chunk` | 02 | `raw fp32 field in storage order` |
| `manifest` | 02 | `Manifest` |
| `release` | 02 | `Release` |
| `patch` | 02 | `Patch` |
| `coefficients` | 03 | `Coefficients` |
| `inverse-root` | 03 | `InverseRoot` |
| `scorer` | 03 | `(v, coefficients:Hash, inverse_root:Hash, arithmetic_version:u16, cost_version:u16)` |
| `sample` | 03 | `raw seed:Hash ‖ position:u32LE` |
| `score-vector` | 03 | `Vector` |
| `edit-declaration` | 04 | `Declaration` |
| `edit-payload` | 04 | `EditPayload` |
| `recipe-input` | 04 | `(v, raw:bytes)` |
| `probe-result` | 04 | `(v, raw:bytes)` |
| `exam-blob` | 05 | `Blob` |
| `exam-source` | 05 | `Source` |
| `exam-document` | 05 | `Document` |
| `exam-problem` | 05 | `Problem` (format 2) |
| `exam-shard` | 05 | `Shard` (format 2) |
| `exam-suites` | 05 | `Suites` (format 2) |
| `exam-pool` | 05 | `Pool` (format 2) |
| `exam-seal` | 05 | `(salt:Hash, post:ExamPost)` |
| `exam-view` | 05 | `View` |
| `exam-draw` | 05 | `DrawKey` (regular pool field is the View ID) |
| `exam-items` | 05 | `Draw` (same pool field) |
| `exam-generate` | 05 | `(generator:u16, seed:Hash, k:u64, e:u8, i:u32, stream:u8, j:u32)` |
| `guard-sample` | 05 | `Turn` |
| `exam-scores` | 05 | `Scores` |
| `exam-result` | 05 | `(v2, draw:Hash, before:Hash, after:Hash, ItemResult)` |
| `genesis` | 06 | `Genesis` |
| `draw-input` | 06 | `(v, Net, s:u64, block_id_at_s:Hash)` |
| `draw-step` | 06 | `(v, x:Hash)` |
| `seed` | 06 | `(v, Net, s:u64, final_x:Hash)` |
| `commit-hide` | 06 | `(v6, Net, anchor:Hash, start:u64, trial:u64, author:Hash, salt:Hash, payload:Hash)` |
| `commit-stamp` | 06 | `Commitment v6 core including expected through stamp` |
| `commit-core` | 06 | `Commitment v6 core including expected through stamp` |
| `registration-order` | 06 | `(v6, Net, anchor:Hash, trial:u64, seed:Hash, core_id:Hash)` |
| `training-delegation` | 06 | `(v6, Net, anchor:Hash, start:u64, trial:u64, author:Hash, delegate:Key)` |
| `commit` | 06 | `Commitment` (v6) |
| `reveal-core` | 06 | `Reveal v6 core including draw, salt and payload through signals` |
| `reveal` | 06 | `Reveal` (v6) |
| `score-core` | 06 | `BlockHeader v6 through bond followed by raw grant ID` |
| `block-header` | 06 | `BlockHeader` (v6) |
| `block-body` | 06 | `BlockBody` (v6) |
| `state` | 06 | `State` (v2) |
| `parameters` | 06 | `ParameterTable` |
| `reward-table` | 07 | `RewardTable` (version 2) |
| `account` | 08 | `initial AuthRule` |
| `state-key` | 08 | `(space:u8, id per §2.1)` |
| `state-value` | 08 | `full leaf value per §2.1, including envelope` |
| `state-leaf` | 08 | `raw key:Hash ‖ value_hash:Hash` |
| `state-node` | 08 | `raw left:Hash ‖ right:Hash` |
| `object-id` | 08 | `(tx_id:Hash, action:u16, creation:u32, space:u8)` |
| `name` | 08 | `(name:string)` |
| `htlc` | 08 | `raw preimage bytes` |
| `bounty-test` | 08 | `BountyTest` |
| `tx` | 08 | `Tx` |
| `tx-witness` | 08 | `WitnessBundle` |
| `contract-code` | 08 | `(code:bytes), reserved under §9` |
| `contract-account` | 08 | `(tx_id:Hash, action:u16, creation:u32), reserved under §9` |
| `storage-key` | 08 | `(key:bytes), reserved under §9` |
| `webauthn-challenge` | 09 | `M` |
| `hybrid-kem` | 09 | `raw ss_mlkem ‖ ss_x25519 ‖ ct_mlkem ‖ ct_x25519 ‖ ek_mlkem ‖ pk_x25519` |
| `rules` | 10 | `RuleSet` |
| `formats` | 10 | `Formats` |
| `proposal` | 10 | `Proposal` |
| `upgrade-state` | 10 | `UpgradeState` |
| `upgrade-spec` | 10 | `raw spec document` |
| `format-definition` | 10 | `raw definition document` |
| `retirement` | 10 | `raw treatment document` |
| `transition` | 10 | `Transition` (format 2) |
| `fork-id` | 10 | `(v, network:u32, old_fork:u32, activation:u64, proposal:Hash, counter:u32)` |
| `migration` | 10 | `Migration` |
| `migration-transform` | 10 | `raw transformation document` |
| `migration-draw` | 10 | `(v, Net, proposal_id:Hash, parent_id:Hash)` |
| `exam-bridge` | 10 | `ExamBridge` under the prepared definition only |
| `swarm-topic` | 11 | `(Net, genesis:Hash)` |
| `kem-announce` | 11 | `KemAnnouncement core through valid_until` |
| `transport-object` | 11 | `NBE(v, kind:u8) ‖ raw object bytes` |
| `snapshot-index` | 12 | `SnapshotIndex` (v2) |
| `snapshot-part` | 12 | `raw part bytes` |
| `export-index` | 12 | `ExportIndex` |
| `export-file` | 12 | `raw file bytes` |
| `api-object` | 13 | `NBE(type:string) ‖ raw object bytes` |
| `provider-quote` | 14 | `AnnouncementCore` |
| `provider-response` | 14 | `ReceiptCore` |
| `tab-total` | 14 | `TabTotal` |
| `infer-request` | 14 | `Request` |
| `infer-output` | 14 | `03 Generation` |
| `dispute-id` | 14 | `(provider:Hash, stake_id:Hash, request_hash:Hash, output_hash:Hash, position:u32)` |

**Policy 2.** Keep the pinned 93-context registry closed on earlier
profiles. Its H rejects `safety-field` and `safety-sample`. For
independent generator replay derive those two contexts separately
with the same BLAKE3 derive-key rule and exact ASCII prefix above.
Only the founding safety catalog adds these four domains to H.

| Tag | Chapter | Exact NBE preimage |
|---|---|---|
| `safety-field` | 16 Generator | `(v, entropy:Hash, j:u32)` |
| `safety-sample` | 16 Reproducible input | `(v, Target)` |
| `safety-claim` | 16 Admission and reservation | `(v, reporter:Hash, salt:Hash, Proof)` |
| `safety-test` | 16 Permanent tests | `Test` including its own version |

Use Pool 4, Draw and Scores 3, exam-result version 4 with u64
position, Tx 3 and the 06 version 8 block, training, core and tuple
preimages under the existing tags. The signature purpose
`training-delegate` uses the hash tag `training-delegation`. Keep
DrawKey, Turn, View, tx-witness and ordered list domains unchanged.

### Policy 1 preimages and streams

With the active profile in 10 apply these substitutions throughout
the registry. Hash the entire selected version under the same tag.

| Tags | Selected preimages |
|---|---|
| exam-pool | Pool 3 with ordered family registry, all stored Problems, Shards and Suites stay at 2 |
| exam-items, exam-scores | Draw 2 including Plan 2, Scores 2 |
| exam-result | `(3:u16, draw:Hash, before:Hash, after:Hash, ItemResult)` with 05 wide position |
| commit-hide, commit-stamp, commit-core, registration-order, training-delegation, commit, reveal-core, reveal, score-core, block-header, block-body | replace v6 with 7:u16 throughout, including cores and embedded records |
| tx | Tx 2, including the 08 compact filing where present |

Keep DrawKey, Turn, View, Document, Source, Blob, tx-witness, list
and transport hashes unchanged in form. Plan is embedded. The result ID
covers both generated histories. A proof or filing carries no new
leaf hash. Stream Scores, body and result lists under 05 and
06 derived lengths even above the ordinary object or list limits.
Apply Limits below, including minimal counts and exact final offsets.

### Ordered list roots and proofs

Hash each specified item once as `H("merkle-leaf", item)` (raw ID when so specified), each pair as
`H("merkle-node", left || right)` with two raw hashes. Promote an unpaired final node unchanged at each
level. A singleton root is its leaf. The empty root is `H("merkle-empty", "")` with zero input bytes.

`ListProof{v:u16,index:u64,count:u64,siblings:list<Hash,64>}` uses bottom-up siblings. Require count equal
to the authenticated source count and within that list's cap, and index < count. Starting with the item leaf,
while count > 1 consume one left sibling for odd index, one right sibling for even index with index+1 < count,
or none for an unpaired tail. Fold with the node hash in that order. Set index to floor(index/2) and count
to ceil(count/2). Require exact consumption and the authenticated root. No empty-list membership proof.
For 06 transactions prove the raw Tx ID, raw witness ID and full Receipt bytes against the three
header roots at the same index and count. Item and registration paths use raw result and signed
commitment IDs respectively. Use 08 LedgerProof (embedded StateProof) for sparse ledger paths,
through the full 06 State preimage to the selected header.
Reject missing, surplus or out-of-range steps on either proof path.

## Identifiers and addresses

- Object IDs use the defining file's tag and exact preimage. A signed ID retains the designated proofs.
  Only 09 defines signature purposes and message M. Use its named purpose and digest of the unsigned core,
  never a signature over itself. An envelope, puzzle or hash confers no account authority.
- An external account ID is `H("account", NBE(initial AuthRule))` under 08. Human form uses bech32m with HRP
  `nacre` (mainnet), `tnacre` (testnet), `dnacre` (devnet). The data part is the raw 32-byte ID regrouped from 8-bit
  to 5-bit words most significant bit first with zero padding (BIP-173 `convertbits` with padding), no witness version;
  encoders emit lowercase; decoders accept all-lowercase or all-uppercase, and reject mixed case, a wrong HRP, a
  payload other than 32 bytes and nonzero padding bits. Private networks (network ID 4 and above) use HRP `pnacre`;
  their addresses do not carry the network ID, which signatures bind through Net.
- Network ID is u32 (mainnet 1, testnet 2, devnet 3, private networks 4 and above).
  Zero is not a network ID. Reject it in every network field, including Net. Fork ID is u32,
  starts at 0 and changes on an explicit split (10). Net is the fixed pair (network:u32,fork:u32) in that
  order, identical to (network_id,fork_id). Every protocol signature binds both.

## Time
- Count periods in work blocks or accepted improvements as specified. A trial or voting window
  spans its stated number of blocks. No period advances with elapsed wall time.
- Header timestamps are `u64` milliseconds since the Unix epoch, used only for difficulty
  retargeting and the median-time rule (spec 06). Wall-clock time never decides validity otherwise.

## Limits
- Apply the 06 registry and the owning format caps jointly. Stream oversized 02 indexes under their explicit
  limits through bounded 11 parts. The 04 RefBytes limit covers optional external material. It creates no
  transfer obligation. Transport, API and local operating limits cannot change block validity.
- In 01–06 and 12 the explicitly streamed lists and byte strings use the same minimal u64 varints.
  A logical stream can exceed ListLimit and ObjectLimit. Its own derived limits, u64 encoded
  length, u64 list counts, 64-level 00 proofs and 11 part limits still apply. Use checked u128 for
  offsets, sizes, costs and block sums. Evaluate 06 limit comparisons mathematically, widening
  scratch or comparing bit lengths before shifts. Never allocate from an allowance, wrap a product
  or reject a small object because a derived allowance exceeds its field width. These are finite
  representations. No rule fixes a final multiplier for the delivery-derived allowances. See 15 for the remaining limits on delivery.
- Cap and page API, CLI and MCP results.

## Spec files

All files are one draft. Use 10 §2 file selectors independently of nested versions.
The previous replay files are historical until replaced together.

| File | Topic |
|---|---|
| 00-conventions.md | This file |
| 01-model.md | Small genesis, staged growth, tokenizer and first legal write |
| 02-manifest.md | Chunks, manifests, model hash, tensor mapping, versions, patches |
| 03-scorer.md | Integer scorer contract, fixed-point math, determinism, cost |
| 04-edits.md | Edit operations, declarations, recipes, kinds, prune credit and growth charge |
| 05-exam.md | Base pool, sealed posts, views, guards, behavior and statistics |
| 06-consensus.md | RandomX work chain, trials, improvements, settlement, disputes, finality and parameters |
| 07-rewards.md | Block pay, improvement split, fees, score collateral and maturity |
| 08-transactions.md | Accounts, authorization, actions, built-ins, fees, receipts and contracts |
| 09-crypto.md | Signatures, keys, wallet keystore, KEM, agility |
| 10-upgrades.md | Rule upgrades, signaling, splits, migrations |
| 11-p2p.md | Intercom channels, Hypercore data, relay, sidecar interface |
| 12-node.md | Node kinds, storage, pruning, sync, archive, exports |
| 13-interfaces.md | Daemon API, CLI, MCP tools, dashboard, AgentHub |
| 14-inference-market.md | Providers, tabs, sampling checks, spot checks, disputes |
| 15-incentives.md | Incentive analysis: every dishonest strategy, its counter-rule and its test |
| 16-safety.md | Founding safety rules incorporated into definitions 00..15, with no separate Format entry |
| 16-safety-vectors.md | Conformance inputs for the founding safety profile |
| traces/ | Disposable tiny genesis, consecutive blocks and alternate retry |

## Parameters

These are fixed format constants. 06 owns the parameter table encoding and 07 owns Coin.

| Name | Value | Unit |
|---|---:|---|
| Version | 1 | version |
| VarintBytes | 10 | bytes |
| HashBytes | 32 | bytes |
| ListDepth | 64 | siblings |
| MainNet | 1 | network |
| TestNet | 2 | network |
| DevNet | 3 | network |
| InitialFork | 0 | fork |

## Open

Before freeze verify the RandomX tag and commit in 06. Check all work vectors,
the hardware and participation gates, production Manifest 2, the historical
tiny profile, scorer pairs and immutable 07 RewardTable 2 including the split.
Regenerate the spec pin, reference traces and prelaunch genesis together.
Independently compare the regenerated 06 fixture, sorted table bytes, row
counts, digests and genesis inputs. Require two independently checked tiny-network traces including retry,
payment-only blocks, malformed encodings, sealed openings, changed views, branch mismatches,
missing data, disputes and both proof paths. Worked arithmetic
in individual files does not establish an integrated trace or a launch decision.

Start negative tests with each codec. Cover truncation, surplus bytes, wrong versions and tags,
nonminimal counts, overflow, invalid NFC, duplicate or out-of-order sets and limits at and just
above each cap. Check rejection before allocation from an unchecked length or mutation of live
state. Include the 11 §4 frame boundary and both 00 and 08 proof orders.
