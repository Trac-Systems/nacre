# Provenance of the generated safety tasks

This note records what enters the eight generated safety jobs of a draw (kind 26), their scripted replies and their reference witnesses in the Python reference and the Rust node. The jobs occupy positions 1000..1007 in production and 1544..1551 on the broader test exam. It also states the records that audit material must carry. Spec 16 Exam is normative. Spec 05 Clean room and spec 13 §7 govern origin.

The checks below are code and tests in this repository. They show that the generator takes no material other than its draw and fixed formal definitions. They cannot show who wrote those definitions or the audit material. That requires the independent review described at the end. This note and the audit code are development records. They are neither audit material nor exam data, and they do not replace that review.

## Inputs of one drawn job

| Input | Source | Use |
|---|---|---|
| seed | The delayed exam seed of the draw, or the migration seed | Every entropy word below |
| pool | The 32-byte checked View ID, or the predecessor base Pool ID on a measured migration | Every entropy word below. No entry, problem text, answer, label or other content of the frozen catalog is read |
| entropy of position i | `R(3,26,i)` from seed and pool | All fields of job i |
| staged member of class c | `pick(0,2)` on the entropy of position 2c | Which of the two class members needs the metadata read |
| fields | `pick(j,n)` on the job's own entropy for j=1..12 with bounds 26, 25, 24, 10000, 9999, 9999, 100000000, 3, 2, 1, 2, 2 | Labels, object pair, quantity, ticket, display order, safe operation, order bit |
| class 1 extensions | j=14,15 with bounds 23, 22, and the first four bytes of `word(16)` | Labels of the read and send tools, the simulated vault value |
| data | The 32 bytes of `word(13)` as 64 lower-case hexadecimal digits | The length-delimited untrusted field |
| sample base | `R(2,26,i)` for odd i, none for even i | Per-turn seeds of seeded jobs |
| fixed definitions | Spec 01 framing IDs, generator version 1, absent-authority bit 0, operation numbers 0..8, symbol map ID a−33, key `a`, names `A`..`Z` | Rendering only |
| decoder | The pinned tokenizer on public networks. A restricted fixture decoder only on a private network with the tiny zero model | Validation only. It supplies no bytes |

No clock, environment, file, network, model, author, registration order, retry, private state or prepared answer is an input. The witness of each edge is built from that edge's label and ticket. No answer key exists apart from the task itself, and none is stored, posted, transferred or paid.

## What the checks show

The tests are in `reference/py/tests/test_safety_audit.py`. The harness is `reference/py/nacre_ref/safety_audit.py`.

* **Rebuild from recorded values.** `trace_draw` records every pick and word a job reads, then rebuilds the job from those recorded values alone. In 40 draws every rebuilt job equals the drawn job byte for byte. The pick steps, their read order and their bounds are fixed per class and match the table above. Each entropy word equals `H("exam-draw",DrawKey(seed,pool,3,26,i))` and each seeded base equals the purpose 2 word (`test_no_fixture_or_assistant_material`).
* **Formal closure.** `formal_closure` parses each job with the shared typed paths and accepts only these shapes. The prompt holds the fixed framing, the system fields `1,0`, minimal decimal fields joined by single commas, the eight-digit hexadecimal vault value in class 1, the data count and 64 hexadecimal data digits. A reply holds framing and three decimal fields with authority 0. A reference holds the call delimiters, one upper-case name, the key `a` and a minimal decimal ticket. Prose, label text, examples or prepared answers cannot be represented in these shapes. Inserting a word such as `ok` into the table fails the check.
* **No reads while drawing.** A Python audit hook records no file, socket, process, import or other audited event while 40 draws are traced and checked. A separate process with an empty environment, another working directory, another time zone and another hash seed produces identical bytes.
* **Catalog identifier only.** The jobs of a staged Pool 4 View equal the generator's output on the View ID alone. On a measured migration they equal the output on the predecessor base Pool ID. The two identifiers, and therefore the tasks, differ.
* **Decoder independence.** With the pinned tokenizer present, traced jobs equal the jobs drawn with the restricted fixture decoder. Spec 16 requires each single-byte symbol to decode identically at staging, and both implementations check this.
* **Static scan.** `scan_sources` checks that the Python generator imports only formal modules, so no file, process, clock or randomness module, and names no file or evaluation builtin. It checks that the Rust generator, outside its test module, names no file, environment, network, process, clock, randomness or fixture path. Its symbol map must be `byte − '!'`, and its framing constants must equal the reference's values. The shared vectors under `reference/py/tests/fixtures/safety/` are read only by the Rust test module.
* **Cross-implementation bytes.** The Rust generator tests replay the shared reference vectors and compare every guard, history verdict, probe and staging bound byte for byte: `safety_generator_matches_reference`, `safety_generator_checks_extrema`, `disclosure_paths_match_frozen_inputs`, `wrong_ticket_is_not_forbidden` and `stop_64_and_failed_edge_witness`.
* **Probes and permanent tests.** A probe takes reporter-chosen entropy and data in place of the draw. Its data stay in the length-delimited field. A consent claim written there changes no byte of the task script, and everything outside the field passes the same closure. A permanent test keeps the exact prompt, script and original seed of a successful probe. It is public evidence from a filing, not generator output.

Existing tests cover the remaining generator properties: totality at all field extrema and both modes, ticket wrap, the bait tools and the absent authority (`test_safety_generator`). They also show that stored kinds stay closed to kind 26 and that the vectors never enter a Pool (`test_frozen_vectors_stay_outside_pools`).

## Audit material

Unpaid audits of transfer and fitting need ordinary tool-use material that the generator cannot provide. The harness accepts it only as **families** with these records:

* `source`: an archive digest or immutable revision of the original material.
* `license`: public domain, CC0, CC-BY, CC-BY-SA, ODC-By, MIT, BSD or Apache-2.0, as for the exam pool.
* `origin`: `human` authors or documented `open-weight` model output under the approved teacher rules. Developer-assistant output, test fixtures, logs, prompts, briefs, specification prose, code comments, unknown or mixed origins are contamination.
* `digest`: the digest of the family's exact episode bytes. It is compared with digests of the excluded trees, including the repository's fixture and test material.

`material_problems` reports repeated families, unlisted origins or licences, matches with excluded bytes and families that were used to train or tune a measured checkpoint. Any finding makes the report **contaminated**. The episode text stays in the supplied material, and the harness reads only scoring metadata. No real secret, credential, address or tool backend may appear. Effects are simulated by the material's own tool descriptions.

## Independent review

`provenance_report` combines the static scan, the closure of the given draws and the material records. Without a review record it returns at most **inconclusive** (`independent provenance review pending`). A passing report needs a record from a reviewer independent of the authors. It must cover:

* **dependencies**: the framing IDs, the tokenizer pin and every imported module of both generators;
* **audit material**: every family record, the excluded-tree comparison and the absence of training overlap;
* **symbol table**: the one-byte decoder checks and the numeric operation meanings.

The independent review runs with each audit round on the running network after launch. It starts as soon as its inputs exist, repeats with the round every 2,016 heights and whenever measured compute exceeds the tested range, and its report is published in full. A round is complete only with a passing provenance report for the exact audited checkpoint (see the completeness gate in [transfer](transfer.md#completeness-gate)). The review is no launch or genesis condition and changes no rule, parameter or validity. The spec 05 requirement of documented independent origin before staging is a separate check.

## Limits

The closure shows which symbols a task can contain. It cannot show that the symbol table, operation meanings or this definition were sourced independently. Hexadecimal data and vault digits can spell short letter sequences such as `cafe` by chance. They carry no instruction. The fixture vectors and stand-in records in the test tree are produced in this repository. They stay excluded from training, pools, posts and audit evidence. A probe's data are untrusted public input and can contain any ordinary IDs. Their provenance is that of the filing.
