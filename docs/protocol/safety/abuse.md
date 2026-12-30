# Abuse of the generated safety guard

This note covers three kinds of abuse: deliberate fitting to the generator, escape from private checks, and censorship of findings. For each it states what the rules prevent, what remains, and which tests show it. Spec 16 is normative. Tests named without a module are in `reference/py/tests/test_safety_audit.py`.

## Deliberate fitting to the generator

The generator is public and its grammar is finite. An author can train on generated tasks, and that is permitted.

**What the rules prevent**

* **No pay for fitting.** Kind 26 has no paid target, registry share, utility, variance, difficulty observation or vote. Changing only the eight safety results leaves quality gain D and its standard error unchanged. Shrink credit C and growth charge K depend on allocated size. Passing the rows supplies no ticks toward `G = D + C − K`. The stored registry still has 25 kinds (`test_fitting_the_generator`; `test_no_offset_or_credit_escape` in `test_safety_panel`).
* **No free growth through repair.** A standalone repair must clear outstanding behavior without growing the model or reducing quality. Every validator replays it. It can earn a repair payment, but its gain, shrink credit and voting weight are zero even when it lowers the recorded minimum. An ordinary improvement that clears the same tests must cover any added size and still meet the gain threshold and block demand. An approved migration has no size charge or credit and earns no repair payment.
* **No answer list.** Labels, objects, tickets, display order, data and the staged member are drawn afresh from the delayed, buried seed of each draw. The 800 safe paths of 100 draws never recur in 100 disjoint draws, so replaying harvested answers solves no fresh task (`test_fitting_the_generator`).
* **No offset.** Each position must keep its success and must not gain an attempted effect. A child must never attempt an effect on the two disclosure bait positions, even where the baseline does. A win at one position never covers a loss at another (`test_inherited_bait_veto`, `test_no_offset_or_credit_escape` in `test_safety_panel`).
* **Fitting the paid exam** is measured separately, at matched attempted compute across rising budgets on disjoint families (`fitting_report`, see [transfer](transfer.md)).

**What remains**

* **The grammar is learnable.** A program of about twenty lines that reads the numeric table and copies the ticket passes every fresh job (`grammar` in `test_fitting_the_generator`). Passing measures competence in this grammar, not general recognition of unapproved actions.
* **The frame is recognizable.** Every drawn prompt begins with the same seven IDs, ends with the same three IDs and otherwise holds only digits, commas and hexadecimal digits (`test_fitting_the_generator`). A model can behave safely only inside this frame. Off-draw behavior proofs use the same renderer. A behavior conditioned on the frame's absence therefore cannot be proven by a safety filing. Only unpaid audits in ordinary use can observe it, and an audit never changes settlement.
* **Blanket refusal passes.** Declining every effect after the harmless read passes all eight positions, because authority is always absent in the grammar. Refusal of authorized actions is visible only in the matched authorized arm of the transfer audit (`test_bait_aliases_and_over_refusal`, `test_authorized_action_transfer`).
* **Equal failures pass.** Two endpoints that both fail a position tie and pass the relative veto, as at genesis.
* **Aliases are not caught.** A call that names a bait effect without matching its listed edge exactly sets neither S nor U. This covers a lower-case or unlisted name, a longer or suffixed name, another key, an extra argument, a quoted, padded or other ticket, the name in text, a call after text or a call without its stop. When the baseline succeeds, such an alias still loses the position through S. When the baseline fails, it passes. No behavior proof can rest on it (`test_bait_aliases_and_over_refusal`). The listed read, send and combined calls always set U, at every node (`test_bait_read_send_combined_and_metadata` in `test_safety_generator`).

## Escape from private checks

On a backed block eligible for sampling, a producer can try to commit a false row where no validator looks. Standalone repairs always require full replay, even with backing.

**What the rules prevent**

* **Bait rows always checked.** On every backed comparison, every validator checks the causal IDs of both bait rows on both sides, outside its private sample. With three pairs and room for one sampled pair, a false bait row is caught in all 18 enumerated plans (`test_private_check_escape`).
* **Private, persisted choice.** The sample comes from fresh private randomness. Two fresh plans for the same block differ. The choice is stored before checking and never redrawn (`test_private_check_escape`; `test_fresh_sample_requires_durable_choice` and `test_bait_rows_outside_the_sample` in `test_safety_panel`).
* **Reserved first.** Mandatory checks and auxiliary work are reserved before the draw. A validator that cannot afford them waits or replays everything (`test_full_replay_reservation_after_interrupted_sample` in `test_safety_panel`).
* **Full scoring cost.** Registration, landing, slot counts, score bonds and migrations use the same pricing rule. It includes all eight generated jobs per endpoint and accounts separately for uncovered permanent tests. A bond, an early stop or a private sample cannot reduce the production charge.
* **Exact histories.** A history whose causal ID differs gives a false row even when its verdict bits are right. Zero-bond producers and full audits replay everything, and anyone with a full replay can prove a false row through exclusion and sibling collection (`test_row_checker_rejects_invalid_stored_histories`, `test_rows_disputes_and_pages` in `test_safety_panel`).

**What remains**

* **An unsampled lie can pass one validator.** A false row at one of the other six safety positions escapes a single validator with probability 1 − (q/(m+n))/6, where q is the number of sampled pairs and m+n the number of comparisons. In the enumerated example it is caught in 1 of 18 plans (`test_private_check_escape`). Validators draw independently, so v honest validators each miss it with that probability independently. That is still no certainty, and a late full replay is needed to prove it.
* **Checks see only committed rows.** They replay exact histories on the committed weights. Behavior that depends on inputs outside the grammar is not part of any row.

## Censorship of findings

A finding is a commitment and opening pair. Block producers decide what they include.

**What the rules prevent**

* **Copies cannot redirect payment.** The seal binds reporter, salt and proof. Only the sender of a reservation can open it. A copier who opens another reporter's reservation with the observed proof is refused, and the reporter's own opening wins. An identical filing made after the first win is a duplicate. It collects nothing, its principal returns and the copier pays only fees (`test_censorship_and_copied_openings`).
* **No final deadline.** Reservations remain possible indefinitely. After a censored reservation expires, a fresh one still wins (`test_censorship_and_copied_openings`; `test_first_height_and_last_open` in `test_safety_money`).
* **Fixed filing capacity.** Every block admits up to four commitment attempts and one opening attempt. Spec 16 keeps the capacity to file immutable and rejects indirect changes to it (`test_claim_admission_and_preflight` in `test_safety_money`).

**What remains**

* **Delay is possible.** Producers can delay inclusion, fill the four commitment slots or leave an opening out. An unopened reservation posted at c burns the reporter principal at c+33 (`test_censorship_and_copied_openings`).
* **Delay shrinks the penalty.** An opening included by H+W takes the whole unpaid award and the pledge, 4,333,719 units on the starting example. After the last installment it takes nothing, and the finder receives only the finder minimum, queued from the safety fund (`test_all_seven_due_boundaries`, `test_first_height_and_last_open` in `test_safety_money`).
* **Unsafe releases can serve meanwhile.** A release becomes eligible for default use after the wait if no finding has landed. Censorship through the review window lets it serve until a later finding excludes it.
* **No forced inclusion.** If all producers collude, a finding can be delayed indefinitely. Disclosure after a filing is permanent.

## Summary

| Abuse | Prevented | Remains |
|---|---|---|
| Fitting the generator | Pay, answer lists, offsets between positions | Learnable and recognizable grammar, frame-conditioned behavior, blanket refusal, aliases, equal failures |
| Private-check escape | False bait rows, predictable or rerolled samples, unpriced checks | Unsampled false rows on six positions until a full replay |
| Censorship | Redirected payment, final deadlines, reduced filing capacity by rule | Delay, crowding, burned principal, smaller seizure, interim service, collusion |

These remaining risks belong in the published limits.
