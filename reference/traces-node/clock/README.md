# Clock and reversal vectors

The vectors feed the Rust and Python controllers independently. The Python
recipe originated at `dc521d2` and the Rust clock vector port uses base `7ca45b75`.
All branches in these vectors use isolated test terms.
The shadow starts with all 32 launch families enabled and both controller
states at zero. The mixed history starts on policy 0 and switches at
height 10081. The switch series establishes score exponent 10 with ten
full delivery windows starting at genesis and then holds it.
Trial arithmetic for the shadow uses a last reset at height zero.

[clock.json](clock.json) contains the observation spans, individual checked baseline
pass counts, explicit starts, closed windows, replacement terms, finality
cases, and useful delivery examples. All spans are inclusive. Feed each
controller one checked record per height, in branch order, and close the
delivery window before computing the next Plan. Blank observations are
idle or ineligible heights. The fixture emits a full ordered baseline for
each eligible shadow height. The changed height at 576 removes family 8's
96th qualifying observation and the replacement branch uses its own frozen
levels for the later recovery observations. Score delivery is a separate
series and the two credit-only heights contribute zero to it.

The expected rows are integer transcriptions of spec 06 §§ Delivered
capacity and Policy 1 difficulty and evidence. The suites also cover 10's
transition rules, the 23/24/25-descendant cases from 12, and the Q1–Q3 and Q5
readings. The policy-1 timing, migration layout, replacement sequences and
large retrieval rosters are arithmetic or controller fixtures. Rust checks
the finality clock on a checked history with an injected adjudicated fault.
Python checks finality with the signed paid-score fixture and a real item
dispute. The Python wire test uses the existing checked upgrade fixture and
its local test pins at 8065. Python also checks generated verdicts using the
reviewed family engine and the pinned tokenizer. The fixtures store only
public inputs and expected observations.

SHA-256 of `clock.json` is
`83da6a608d44e21410efce1e2d46a7b4fcacdb7bcee7750b070991565721033a`.
