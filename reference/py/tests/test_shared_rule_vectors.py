"""Generate and verify shared consensus and trial rule vectors.

Run this module with --write to regenerate the checked-in Python outputs.
"""
import json
import sys
import unittest
from math import prod
from dataclasses import astuple, replace
from functools import cache
from pathlib import Path

from reference.py.nacre_ref.admission import (
    AdmissionRules, Commitment, MigrationOutcome, Registered, RegistrationState, Reveal, TrialContext, Usage,
    check_migration, check_opening, finish_registrations, hide_payload, priority, registration_fee, select,
)
from reference.py.nacre_ref.capacity import (
    POINT, Capacity, CapacityRules, ComparisonDelivery, Controller, Delivery, ParentDelivery,
    byte_limits, edit_limits, historical_service, keep, layout_prices, score_limits, scoring_coefficients,
    useful_delivery, work_charge,
)
from reference.py.nacre_ref.crypto import TestKey
from reference.py.nacre_ref.edits import Op
from reference.py.nacre_ref.grants import (
    Backing, Grant, GrantExposurePoint, MiningProof, check_mode, grant_exposure, grant_setup_quote,
    lock, mature_return, maturity_height, mining_grant_status, required_bond, settle_filing,
    split_forfeiture, usable_bond,
)
from reference.py.nacre_ref.ledger import Account
from reference.py.nacre_ref.model import EMBED, HEAD, NORM, MAX_U64, Model, PRODUCTION, Region
from reference.py.nacre_ref.nbe import H, Reader, V1, root, varint
from reference.py.nacre_ref.rewards import apportion, block_awards, reward
from reference.py.nacre_ref.scorer import Work
from reference.py.nacre_ref.trials import (
    ExamAttempts, MissingTrialData, TrialRules, V6, check_expected_landing,
    check_layout_age, landing_start, open_trial, registering_starts,
)
from reference.py.tests.test_admission import declaration, enroll_at, frame
from reference.py.tests.test_capacity import layouts, with_words
from reference.py.tests.test_grants import score_header

FIXTURE = Path(__file__).parent / "fixtures/shared-rules/rules.json"
LAUNCH = [131437182843904, 16339945549728, 197897824]
LARGE = [34578259289173248, 31990194031442242, 4649053886]
EXP = [0, 0, 0, 0]
STAGE_LIMITS = [8589934592, 2000000, 2100000]
WIDENED = [140367509847040, 25270272552864]
ONE = 0x3f800000


def digest(byte):
    return bytes([byte]) * 32


def cases():
    yield "launch_partial_delivery", "points", [LAUNCH, EXP, [160040761860096, 4, 1, 1, 1]]
    for live, anchor in [(4, 5), (5, 4)]:
        yield f"old_start_live_{1 << live}", "score", [
            [2510962469018880, 0, 197897824], [live, 4, 1, 6], [anchor, 1, 2, 0], 0, 160040761860096]
    for e in [0, 6, 12]:
        yield f"registration_only_{1 << e}", "points", [LAUNCH, [0, 0, 0, e], [0, 0, 0, 1, 1]]
        yield f"steady_frozen_body_{1 << e}", "wire_limits", [[e, e, e, e], [e, e]]
    for e in [1, 9, 10]:
        words, fields = (522563168, 8235) if e == 1 else (313326811966, 4781498)
        yield f"dense_data_positions_{1 << e}", "thresholds", [
            LAUNCH, [0, e, e, 0], [0, 4 * words, fields, 0, 0]]
    for e in [0, 6, 7, 8]:
        for positions in [404352, 273280]:
            yield f"large_recovery_{1 << e}_{positions}", "score", [
                LARGE, [e, 0, 0, 0], [e, 0, 0, 0], 0, 2 * LARGE[2] * positions]
    yield "recovery_boundary_equal", "score", [[(720000000000000 - (1 << 30)) // 3,
        (720000000000000 - (1 << 30)) % 3, 10], EXP, EXP, 0, 2732800]
    yield "recovery_boundary_one_below", "score", [[(720000000000000 - (1 << 30)) // 3,
        (720000000000000 - (1 << 30)) % 3 + 1, 10], EXP, EXP, 0, 2732800]
    yield "sparse_recovery_parent_one", "score", [[*LARGE[:2], 1], [7, 0, 0, 0], EXP, 0, 273280]
    yield "zero_recovery_parent_productive_child", "score", [[*LARGE[:2], 0], [7, 0, 0, 0], EXP, 0, 273280]
    yield "shorter_graded_draw_in_recovery", "score", [LARGE, [7, 0, 0, 0], EXP, 0, LARGE[2] * 275000]
    for count, value in [(8, POINT), (16, POINT // 2), (7, POINT), (4, POINT)]:
        yield f"delivery_window_{count}_{value}", "controller", [
            LAUNCH, 168, [[1, count, [0, value, 0, 0, 0]]], [144, 167, 168]]
    yield "window_undo_replacement_168", "controller", [
        LAUNCH, 168, [[1, 7, [0, 0, 32768, 0, 0]], [144, 144, [0, 0, 32768, 0, 0]]], [144, 167, 168]]
    for last, name in [(POINT, "exact"), (POINT - 1, "short")]:
        yield f"four_height_hold_{name}", "controller", [
            LAUNCH, 312, [[1, 8, [0, POINT, 0, 0, 0]], [169, 171, [0, 2 * POINT, 0, 0, 0]],
                          [172, 172, [0, 2 * last, 0, 0, 0]]], [168, 312]]
    yield "four_independent_resources", "controller", [
        LAUNCH, 456, [[1, 8, [720000000000000, POINT, 32768, 4, 0]],
                      [169, 176, [1440000000000000, 0, 32768, 0, 0]],
                      [313, 320, [0, POINT, 0, 4, 0]]], [168, 312, 456]]
    yield "work_only_launch_first_hundred", "controller", [
        LAUNCH, 168, [[18, 18, [80020380930048, 2090252672, 8235, 1, 2678]],
                      [19, 117, [160040761860096, 2090252672, 8235, 1, 2678]]], [167, 168]]
    yield "eight_recovery_doublings", "controller", [
        LARGE, 1320, [[1, 1320, [3759708473823744, 0, 0, 0, 0]]], [168, 312, 1175, 1176, 1320]]
    for profile, e, n in [(0, 0, 1), (1, 5, 8), (2, 9, 23), (2, 13, 389)]:
        yield f"packing_{profile}_{1 << e}", "packing", [profile, e, n]
    for name, panels, positions, service in [
        ("launch_five_panels", [LAUNCH[0]] * 5, 4096, LAUNCH[1]),
        ("launch_to_320b", [LAUNCH[0], 15088062602465024], 4903634, 5840009595110594),
        ("dense_320b_after_decay", [15088062602465024] * 2, 4894921, 5840009595110594),
        ("append_slot_8192", [LARGE[0], 34578350707774592], 344, 31990284338270529),
    ]:
        yield name, "work", [panels, positions, service]
    yield "space_scales_independently", "edit_limits", [4, 2, 3, 1]
    for name, stage, diff, pair, success, e in [
        ("migration_4095", [1, 1, 1], [4095, 100000], [LAUNCH[0]] * 2, LAUNCH[:2], 0),
        ("migration_16983", [4380360862, 16983, 16983], [16983, 6579297280],
         [LAUNCH[0], WIDENED[0]], WIDENED, 0),
        ("migration_actual_draw", [4380360862, 16983, 16983], [16983, 6579297280],
         [90000000000000, 100000000000000], WIDENED, 0),
        ("migration_needs_next_position", [1, 1, 1], [32768, 200000], [LAUNCH[0]] * 2, LAUNCH[:2], 0),
        ("migration_ignores_higher_live_position_unit", [1, 1, 1], [32769, 200000],
         [LAUNCH[0]] * 2, LAUNCH[:2], 1),
        ("migration_raw_at_limit", [1, 1, 1], [1, 17179869184], [LAUNCH[0]] * 2, LAUNCH[:2], 1),
        ("migration_raw_over_limit", [1, 1, 1], [1, 17179869185], [LAUNCH[0]] * 2, LAUNCH[:2], 1),
        ("migration_staging_pending", None, [4095, 100000], [LAUNCH[0]] * 2, LAUNCH[:2], 0),
        ("migration_job_work_exact", [1, 1, 1], [0, 0], [150000000000000] * 2, LAUNCH[:2], 0),
        ("migration_job_work_one_over", [1, 1, 1], [0, 0], [150000000000000, 150000000000001], LAUNCH[:2], 0),
    ]:
        yield name, "migration", [stage, diff, pair, success, e, [720000000000000] * 2]
    for i, label in enumerate(["bytes", "objects", "parts"]):
        for delta in [0, 1]:
            stage = STAGE_LIMITS.copy()
            stage[i] += delta
            yield f"migration_stage_{label}_{delta}", "migration", [
                stage, [1, 24], [LAUNCH[0]] * 2, LAUNCH[:2], 0, [720000000000000] * 2]
    for loss, success in [(569255435067296, 596046416076704), (569255435067295, 596046416076704),
                          (569255435067296, 596046416076703)]:
        yield f"migration_outcome_{loss}_{success}", "migration", [
            [4380360862, 16983, 16983], [16983, 6579297280], [LAUNCH[0], WIDENED[0]], WIDENED, 0,
            [loss, success]]
    for name, rows, charge, rank, fits in [
        ("rowless_work_only_recovery", 0, 0, 0, False),
        ("full_launch", 1544, 272179412334592, 64, True),
        ("full_one_unit_work_exact", 1544, 300000000000000, 0, True),
        ("full_work_one_over", 1544, 300000000000001, 0, True),
        ("full_rank_65", 1544, 272179412334592, 65, True),
        ("full_10b_loads_alone", 1544, 328472471240704, 0, True),
        ("full_multiple_comparisons", 3088, 272179412334592, 0, True),
        ("full_framing_fails", 1544, 1, 0, False),
    ]:
        yield name, "full", [rows, charge, rank, fits]
    for start, reset, register in [(1, 0, 2), (2, 0, 2), (3, 0, 2), (19, 18, 2),
                                    (20, 19, 2), (169, 0, 2), (1177, 0, 2),
                                    (101, 100, 2), (119, 118, 2), (3, 0, 3),
                                    (MAX_U64 - 17, 0, 2), (MAX_U64 - 117, 0, 2)]:
        yield f"schedule_start_{start}_register_{register}", "schedule", [start, reset, register]
    for name, start, position, current, expected, last_structural in [
        ("first_start_may_predict", 1, 0, 21, 21, 0),
        ("same_model_different_author", 2, 0, 21, 21, 0),
        ("idle_parent_carries_model", 2, 0, 21, 21, 0),
        ("mismatch_after_omission", 2, 0, 24, 21, 0),
        ("combined_batch_model_matches", 3, 0, 23, 23, 0),
        ("intermediate_model_fails", 3, 0, 23, 22, 0),
        ("competing_children_second", 2, 1, 21, 21, 0),
        ("independent_child_can_follow", 2, 1, 21, None, 0),
        ("structural_flush", 3, 0, 21, 21, 2 + 1),
        ("independent_retry", 19, 0, 24, None, 18),
    ]:
        yield name, "parent", [start, position, current, expected, last_structural]
    for name, start, reset, uses, structural in [
        ("work_only_maturity_boundary", 100, 0, 1, False), ("paid_one_use", 101, 64, 1, False),
        ("paid_structural", 101, 64, 1, True), ("work_only_retry", 101, 46, 1, True),
        ("paid_320b_72_uses", 101, 100, 72, False), ("paid_launch_dense", 101, 100, 2678, False),
        ("one_extra_use_still_billed", 101, 100, 2, False),
    ]:
        yield name, "fee", [start, reset, uses, structural]
    yield "exam_limit_failed_attempts", "exam", [[56, 100], [57, 32768]] * 4 + [[56, 100], [57, 1]]
    yield "exam_limit_open_bytes", "exam", [[57, 32769], [57, 16000], [57, 16000], [57, 16000], [57, 16000]]
    for installed in (False, True):
        yield f"grant_setup_installed_{installed}", "grant_quote", [installed, 1000]
    for name, reward, tips, height in [
        ("first_improvement", 385802, 0, 18), ("second_improvement", 771604, 0, 19),
        ("peak", 5000000000, 0, 509), ("peak_11_tips", 5000000000, 11, 509),
        ("first_migration_lock", 0, 0, 10081),
    ]:
        yield name, "liability", [reward, tips, height]
    for name, at, pin, collect_at, closed in [
        ("grant_reversible_close", 532, 508, 0, 509),
        ("grant_pinned_close", 533, 509, 0, 509),
        ("historic_query_before_current_pin", 509, 533, 0, 509),
        ("grant_close_replaced_by_collection", 532, 508, 509, 0),
        ("grant_exposure_incomplete", 532, 508, 0, -1),
    ]:
        yield name, "exposure", [at, pin, collect_at, closed]
    for byte in [0x33, 0x34]:
        yield f"v6_codec_salt_{byte:02x}", "codec", [0x0031544e, 0, 1, 0, 17, 34, byte, 68,
                                                   85, 102, 119, 136, 153, 170]
    for name, offset, operations in [
        ("low_rank_compression", 0, [[1, 8, 4, 8]]),
        ("productive_copy_and_zero", 1, [[2, 2, 0, 0], [3, 2, 0, 0]]),
        ("replace_per_operation_cap", 0, [[0, 1, 0, 0], [2, 20, 0, 0]]),
        ("split_inside_field", 0, [[0, 2, 0, 0], [0, 2, 0, 0]]),
    ]:
        yield name, "delivery", [offset, operations]
    for gain in [0, 0x36800000, 0x37800000, ONE]:
        for enabled in [8, 9]:
            yield f"inactive_ffn_gain_{gain}_enabled_{enabled}", "activity", [gain, enabled]

    group_entries = [[101, i, None, 10 + i, None, i, 1] for i in range(1, 10)]
    yield "registration_four_plus_four_selected_roots", "enrollment", [
        group_entries, [[i, 2200] for i in range(1, 10)], [
            ["enroll", 101, [0, 1, 2, 3]], ["enroll", 102, [4, 5, 6, 7]],
            ["enroll", 102, [4, 5, 6, 7, 8]], ["select", 101, [1, 4], 20, False],
            ["select", 101, [4], 20, False], ["select", 101, [4, 1], 20, False],
        ]]
    shared = [[1, 1, None, 11, 77, 1, 1], [1, 2, None, 11, None, 2, 1],
              [1, 1, None, 11, 77, 1, 2], [18, 1, None, 10, None, 1, 1],
              [19, 1, None, 10, None, 1, 1]]
    for reverse in [False, True]:
        entries = [replace_author(row, {1: 2, 2: 1}) for row in shared] if reverse else shared
        yield f"exclusive_turns_author_order_{reverse}", "enrollment", [entries, [], [
            ["save", 0], ["enroll", 1, [0, 1, 2]], ["select", 1, [0], 77, False],
            ["enroll", 18, [3]], ["finish", 18, []], ["enroll", 19, [4]],
            ["restore", 0], ["enroll", 1, [0, 1]], ["finish", 9, [], True], ["enroll", 18, [3]],
        ]]
    chain = [[a, a, None, 50 + a, (a > 1 and a + 40) or None, a, 1] for a in range(1, 20)]
    yield "eighteen_rotating_live_turns_through_deadline", "enrollment", [chain, [], [
        *[["enroll", a, [a - 1]] for a in range(1, 19)], ["finish", 18, []],
        ["enroll", 19, [18]], ["select", 18, [17], 0, False], ["select", 19, [18], 59, False],
    ]]
    yield "outstanding_chain_stops_at_first_due_pair", "enrollment", [chain, [], [
        *[["enroll", a, [a - 1]] for a in range(1, 18)], ["enroll", 19, [17, 18]],
        ["select", 18, [17], 0, False], ["select", 18, [17], 58, False],
        ["select", 19, [18], 59, False],
    ]]
    paid = [[101, 1, None, 11, None, 1, 1], [102, 2, 9, 12, 21, 2, 1],
            [103, 3, None, 13, 22, 3, 1], [102, 4, 9, 14, 21, 4, 1]]
    for principal in [1100, 2200]:
        yield f"named_parent_competition_and_paid_forfeits_{principal}", "enrollment", [
            paid, [[1, 1100], [3, 1100], [9, principal]], [
                ["enroll", 101, [0]], ["enroll", 102, [1, 3]], ["save", 0], ["enroll", 103, [2]],
                ["finish", 118, []], ["select", 102, [1], 21, False], ["select", 102, [1], 0, False],
                ["select", 102, [1, 3], 21, True], ["finish", 119, []], ["finish", 120, []],
                ["restore", 0], ["enroll", 103, [2]],
            ]]
    conflict = [[101, 1, None, 11, None, 1, 1], [101, 2, None, 12, None, 1, 1]]
    yield "omitted_reservation_and_reversed_priority", "enrollment", [
        conflict, [[1, 1100], [2, 1100]], [
            ["enroll", 101, [0, 1]], ["select", 101, [0, 1], 0, True],
            ["select", 101, [1], 0, False], ["select", 101, [0], 0, False],
        ]]

    for name, parent, current, configured in [
        ("both_snapshots_exact", 1000000, 1000000, 9),
        ("parent_one_unit_short", 999999, 1000000, 9),
        ("post_tx_one_unit_short", 1000000, 999999, 9),
        ("first_use_at_creation_height", None, 1000000, 9),
        ("missing_post_tx", 1000000, None, 9),
        ("wrong_configured_id", 1000000, 1000000, 8),
    ]:
        yield name, "usable_bond", [parent, current, configured]
    for principal in [250005000000, 260005199999, 260005200000]:
        yield f"twenty_fifth_and_twenty_sixth_{principal}", "continuous_locks", [principal, 509, 26]
    for mismatch, tips in [(False, 0), (True, 0), (True, 11)]:
        yield f"same_parent_filing_{mismatch}_{tips}", "filing", [mismatch, tips, 0]
    yield "same_height_filing_required", "filing", [True, 0, 1]
    yield "reversible_close_alongside_new_grant", "grant_status", [532, 508, 8, 8]
    yield "pinned_close_alongside_new_grant", "grant_status", [533, 509, 9, 8]

    yield "pre_sum_rounding_scale_overflow", "rounding", [3, 1, (1 << 128) - 1, MAX_U64]
    for count in [35, 36]:
        yield f"launch_dense_S_{count}", "controller", [
            LAUNCH, 168, [[1, count, [160040761860096, 0, 0, 0, 0]]], [168]]
    yield "nine_idle_windows_after_512", "decay", [9, 1320, [167, 168, 1319, 1320]]
    yield "window_rollback_last_matured_delivery", "undo", [144, 168, list(range(1, 8)) + [144]]
    yield "rank_two_encoding", "low_rank", [4096, 2048, 2]
    for e in [0, 1, 9]:
        yield f"low_rank_padding_{1 << e}", "low_rank", [98304, 512, 64 << e]
    for k in [1, 64, 4096]:
        yield f"failed_path_cost_k{k}", "path_costs", [k, 600, 18, 24, 1100, 2678]
        yield f"competing_chain_load_k{k}", "ceiling", [k]
    for rows in [4, 32]:
        yield f"rows_max_bytes_{rows}_comparisons", "rows", [rows, 1544, 70984]
    yield "sample_and_package_at_launch", "sample", [
        [940, 60, 512, 32], [160, 2048, 256, 8256], 32, 500, 4,
        [2, 1, 101802, 1, 1, 1, 32989, 3667, 2, 70984], 2199737025]
    yield "delay_encoding_full_and_tiny", "delay", [1024, 16777216, 4]
    for profile in range(3):
        yield f"dense_edit_representation_{profile}", "edit_representation", [profile]
    yield "historical_service_genesis", "history_prices", [3, list(range(1, 18))]
    yield "historical_service_last_sixteen", "history_prices", [50, list(range(1, 18))]
    yield "historical_service_pending", "history_prices", [50, [12, 11]]
    yield "registering_three_height_window", "registration_window", [10, 0, 3]
    yield "transition_cancels_registration", "registration_window", [10, 10, 3]
    yield "two_winners_sets_under_live_320b", "aggregate", [
        1073741824, 32768, 131072, [[603979776, 9216, 72], [603979776, 9216, 72]]]
    yield "aggregate_uses_at_limit", "aggregate", [
        1073741824, 32768, 131072, [[65536, 16, 65536], [65536, 16, 65536]]]
    yield "aggregate_uses_one_over", "aggregate", [
        1073741824, 32768, 131072, [[65536, 16, 65536], [65537, 16, 65537]]]
    yield "copy_declaration_realizable_limits", "copy_limits", [32, 512, 4, 48724, 21, 16777216]
    for n in [2341, 65536]:
        yield f"ten_billion_field_split_{n}", "fragmentation", [n, 65536, 32, 2048]
    yield "large_growth_append_boundary", "growth", [34578259289173248, 34578350707774592,
        31990284338270529, 344, 128, 256]
    for opening in [60000000000000000, 120000000000000000]:
        yield f"rising_tail_{opening}", "tail", [5000000, opening, True]
    for pool, gains in [(337577, [6, 5]), (5, [1, 1, 2]), (5, [1, 1, 1, 1])]:
        yield f"award_apportionment_{pool}_{len(gains)}", "split", [pool, gains]
    yield "drought_payments_and_exact_supply", "conservation", [17, 120, 52560, 385802, 771604, 11]

    extended = [[101, i, None, 10 + i, None, i, 1] for i in range(1, 10)]
    yield "winners_over_extended_registration_window", "enrollment", [
        extended, [[i, 2200] for i in range(1, 10)], [
            ["enroll", 101, [0, 1, 2]], ["enroll", 102, [3, 4, 5]], ["enroll", 103, [6, 7, 8]],
            ["select", 101, list(range(8)), 0, True], ["select", 101, list(range(9)), 0, True],
        ], 3]
    yield "signed_opening_and_prefix_replay", "opening", [0x33, 5, "c21 encoded payload",
        ["unchanged", "wrong_salt", "signed_id", "author", "wrong_start", "wrong_length", "changed_draw",
         "different_recipe", "different_declaration"]]
    yield "large_layout_append_growth_arithmetic", "big_layout", [
        43, 4213, 8192, 2048, 896, 1000100993637, 29638383, 1006143023, 342195]
    yield "migration_widened_mtp_layout", "widened_layout", [11264]
    yield "maximum_value_charge_wide_scaling", "edit_limits", [0, 96, 97, 98]


def replace_author(entry, authors):
    return [entry[0], authors.get(entry[1], entry[1]), *entry[2:]]


def values(items):
    return [str(value).lower() if isinstance(value, bool) else str(value) for value in items]


def reproduce(rule, inputs):
    if rule in ("points", "thresholds"):
        parent, live, numerators = inputs
        points = Delivery(*numerators).points(ParentDelivery(*parent), Capacity(*live))
        if rule == "points":
            return values(points)
        return values([(threshold * POINT + p - 1) // p for p in points[1:3] for threshold in (8, 4)])
    if rule == "rounding":
        unit, one, overfull, largest = inputs
        rules = CapacityRules(payload_unit=unit)
        third = Delivery(data=one).points(ParentDelivery(*LAUNCH), Capacity(), rules)[1]
        over = Delivery(data=overfull, positions=overfull)
        return values([third, 3 * third, *over.points(ParentDelivery(*LAUNCH), Capacity(), rules),
                       over.points(ParentDelivery(*LAUNCH), Capacity(data=largest), rules)[1]])
    if rule == "decay":
        initial, end, checkpoints = inputs
        parent = ParentDelivery(*LAUNCH)
        controller = Controller()
        for h in range(1, initial * 144 + 25):
            observation = Delivery(*(1 << 64,) * 5) if h <= initial * 144 and (h - 1) % 144 < 8 else Delivery()
            controller = controller.advance(parent, h, observation)
        out = []
        for relative in range(1, end + 1):
            controller = controller.advance(parent, initial * 144 + 24 + relative)
            if relative in checkpoints:
                out.extend(controller.capacity)
        return values(out)
    if rule == "undo":
        replace_at, end, heights = inputs
        parent = ParentDelivery(*LAUNCH)
        controller = Controller()
        for h in range(1, end + 1):
            if h == replace_at:
                fork = controller
            observed = Delivery(positions=32768) if h in heights else Delivery()
            controller = controller.advance(parent, h, observed)
        for h in range(replace_at, end + 1):
            observed = Delivery(positions=32768) if h in heights and h != replace_at else Delivery()
            fork = fork.advance(parent, h, observed)
        return values([controller.capacity.positions, fork.capacity.positions])
    if rule == "controller":
        parent, end, runs, checkpoints = inputs
        controller = Controller()
        out = []
        for h in range(1, end + 1):
            observation = next((Delivery(*d) for lo, hi, d in runs if lo <= h <= hi), Delivery())
            controller = controller.advance(ParentDelivery(*parent), h, observation)
            if h in checkpoints:
                out.extend(controller.capacity)
        return values(out)
    if rule == "score":
        raw_parent, raw_live, raw_anchor, promised, numerator = inputs
        parent, live = ParentDelivery(*raw_parent), Capacity(*raw_live)
        limits = score_limits(live, live.for_landing(Capacity(*raw_anchor)), parent.panel, parent.service, promised)
        recovery, denominator = parent.terms(live, CapacityRules())
        price = denominator[0] << denominator[1]
        return values([*astuple(limits), recovery, price, Delivery(numerator).points(parent, live)[0]])
    if rule == "wire_limits":
        return values(byte_limits(Capacity(*inputs[0]), inputs[1]))
    if rule == "packing":
        profile, e, comparisons = inputs
        model = layouts()[profile]
        live = Capacity(e, e, e, e)
        panel, service = layout_prices(model)
        limits = score_limits(live, live, panel, service)
        work, _ = work_charge([panel] * (1 + comparisons), model.bounds[2])
        return values([panel, service, limits.slots, limits.block, work])
    if rule == "work":
        panels, positions, service = inputs
        work, _ = work_charge(panels, positions)
        return values([work, keep(panels[-1], service)])
    if rule == "edit_limits":
        return values(astuple(edit_limits(Capacity(*inputs))))
    if rule == "migration":
        stage, diff, pair, success, e, budgets = inputs
        outcomes = tuple(MigrationOutcome(*prices, 12, True, edit_limits(Capacity(e, e, e, e)), budget)
                         for prices, budget in zip([LAUNCH[:2], success], budgets, strict=True))
        try:
            checked = check_migration(stage, STAGE_LIMITS, diff, pair, outcomes, historical_service=LAUNCH[1])
            return values([checked.work, *checked.reserves])
        except MissingTrialData:
            return ["pending"]
        except ValueError:
            return ["reject"]
    if rule == "full":
        rows, work, rank, fits = inputs
        try:
            return [check_mode(score_header(18, digest(1), rows=rows), None, 0, 0, work, Usage(rank=rank),
                               one_unit_framing=fits)]
        except ValueError:
            return ["reject"]
    if rule == "schedule":
        start, reset, registrations = inputs
        try:
            rules = TrialRules(register=registrations)
            trial = open_trial(start, reset, rules)
            return values([trial.anchor_height, trial.j, trial.c, trial.s, trial.f - 1, trial.f, trial.b,
                           landing_start(trial.b, reset, rules)])
        except ValueError:
            return ["reject"]
    if rule == "parent":
        start, position, current, expected, structural = inputs
        try:
            check_layout_age(open_trial(start, 0), structural)
            check_expected_landing(None if expected is None else digest(expected), position, digest(current))
            return ["ok"]
        except ValueError as error:
            return [str(error)]
    if rule == "fee":
        start, reset, uses, structural = inputs
        trial, rules = open_trial(start, reset), AdmissionRules()
        fee = registration_fee(trial, uses, structural, rules)
        bits = rules.stamp_bits + rules.structure_bits * structural + rules.free_bits * (fee == 0)
        return values([fee, bits, 17 * fee, 18 * fee])
    if rule == "exam":
        state, out = ExamAttempts(), []
        for tag, size in inputs:
            try:
                state = state.include(tag, size)
                out.extend(values(astuple(state)))
            except ValueError:
                out.append("reject")
        return out
    if rule == "grant_quote":
        quote = grant_setup_quote(*inputs)
        principal = 10000200000
        total = principal + quote.deposit + quote.units
        return values([*astuple(quote), total, 10002800000 - total, total - 10002700000])
    if rule == "liability":
        gross, tips, height = inputs
        bond = required_bond(gross, tips)
        return values([bond, *split_forfeiture(bond), height + 24, height + 25, maturity_height(height)])
    if rule == "usable_bond":
        before, after, configured = inputs
        parent, current = [Backing(None if amount is None else replace(fixture_grant(1000000), free=amount), 0)
                           for amount in (before, after)]
        return values([usable_bond(1000000, digest(1), digest(configured), key().public, parent, current)])
    if rule == "continuous_locks":
        return continuous_locks(*inputs)
    if rule == "filing":
        return filing(*inputs)
    if rule == "grant_status":
        at, pin, configured, current = inputs
        historical = grant_history(at, pin, 0, 509)
        state = mining_grant_status(digest(configured), replace(fixture_grant(2000000), id=digest(current)),
                                    0, [historical])
        return values([state.configured.hex(), state.current.hex(), state.limit, state.free, state.locked,
                       state.lost, state.remaining_risk, state.usable_bond, state.last_closed.id.hex(),
                       state.last_closed.closed, state.last_closed.pinned, state.last_closed.rollback_risk])
    if rule == "exposure":
        try:
            return values(astuple(grant_history(*inputs))[1:])
        except MissingTrialData:
            return ["pending"]
    if rule == "low_rank":
        m, n, k = inputs
        cells = m * n
        return values([cells, cells // 65536, cells * k, (m + n) * k, 4 * ((m + n) * k + 1)])
    if rule == "path_costs":
        k, seconds, blocks, finality, fee, uses = inputs
        opportunities = 86400 // seconds
        attempts = 1 + (16 * 8 + 4) * k
        return values([attempts, attempts * fee, opportunities * k, blocks * k,
                       opportunities // blocks, opportunities - blocks + 1, opportunities - blocks,
                       blocks + finality, 17 * fee, 18 * fee, 18 * (1000 + 100 * uses)])
    if rule == "ceiling":
        e = inputs[0].bit_length() - 1
        cap = Capacity(e, e, e, e)
        body, _ = byte_limits(cap, [e, e])
        return values([8 << e, body >> 20, edit_limits(cap).payload >> 30,
                       1544 * score_limits(cap, cap, *LAUNCH[:2]).slots])
    if rule == "rows":
        comparisons, per_count, per_bytes = inputs
        count = comparisons * per_count
        return values([count, comparisons * per_bytes + len(varint(count))])
    if rule == "sample":
        strata, lengths, divisor, load, comparisons, parts, detached = inputs
        work = Work(Model(PRODUCTION))
        quota = [(count + divisor - 1) // divisor for count in strata]
        prefix = [work.prefix(length) for length in lengths]
        pair = 2 * (load * work.packed_bytes + sum(n * cost for n, cost in zip(quota, prefix)))
        package = sum(parts) + detached
        return values([*quota, *prefix, work.packed_bytes, pair, pair * comparisons, sum(parts),
                       package, (package + (1 << 20) - 1) >> 20, package + 591, package + 3997])
    if rule == "delay":
        segments, steps, tiny = inputs
        return values([segments * steps, 2 + len(varint(segments)) + 32 * segments,
                       2 + len(varint(tiny)) + 32 * tiny])
    if rule == "edit_representation":
        profile = layouts()[inputs[0]]
        count = declaration_bytes = payload = 0
        for tensor in profile.tensors():
            router = ".mlp.gate." in tensor.name
            regions = tensor.shape[0] if router else 1
            cells = prod(tensor.shape) // regions
            slot = 0 if router or ".mlp.experts." in tensor.name else None
            region_bytes = len(Region(0, ((0, 1),) * len(tensor.shape), slot).encode())
            count += regions
            declaration_bytes += regions * (9 + region_bytes)
            payload += regions * (1 + region_bytes + len(varint(cells)) + 4 * cells)
        framing = len(varint(count))
        return values([count, 12 + framing + declaration_bytes, 51 + framing + payload])
    if rule == "history_prices":
        from types import SimpleNamespace
        height, prices = inputs
        try:
            return values([historical_service([SimpleNamespace(service=lambda _, p=price: p) for price in prices], height)])
        except ValueError:
            return ["pending"]
    if rule == "registration_window":
        height, transition, length = inputs
        return values(registering_starts(height, transition, TrialRules(register=length)))
    if rule == "aggregate":
        cells, positions, uses, charges = inputs
        limits = replace(edit_limits(Capacity()), cells=cells, positions=positions, uses=uses)
        total = Usage()
        try:
            for c, p, u in charges:
                total = total.add(Usage(cells=c, positions=p, uses=u), limits)
            return values([total.cells, total.positions, total.uses])
        except ValueError:
            return ["reject"]
    if rule == "copy_limits":
        tensors, rows, columns, first, routed, group = inputs
        ops = tensors * rows * columns
        uses = 2 * ops
        declaration_bytes = 12 + len(varint(uses)) + 43 * uses
        first_dec = 15 + 86 * first
        last_dec = 15 + 86 * (first - 1) + 78 * routed + 43
        records = [3626 + first_dec] * 3 + [3626 + last_dec]
        assert group == 1 + sum(records)
        return values([ops, uses, declaration_bytes, tensors * 2, *records, 1 + sum(records)])
    if rule == "fragmentation":
        destinations, fields, rows, columns = inputs
        data = 4 * fields * rows * columns
        observed = Delivery(data=data, positions=fields, registrations=1, destinations=destinations)
        points = observed.points(ParentDelivery(*LAUNCH), Capacity(4, 3, 1, 0))[3]
        fee = registration_fee(open_trial(101, 100), destinations)
        return values([data, fields, points, 8 * points, fee])
    if rule == "growth":
        before, after, service, positions, small, large = inputs
        work, _ = work_charge([before, after], positions)
        reserve = keep(after, service)
        return values([work, reserve, reserve - small * 720000000000000, reserve <= large * 720000000000000])
    if rule == "tail":
        ordinal, epoch_supply, tail = inputs
        gross, epoch, flag = reward(ordinal, epoch_supply, epoch_supply, tail)
        return values([gross, epoch, int(flag), required_bond(gross, 0)])
    if rule == "split":
        pool, gains = inputs
        return values(apportion(pool, gains)["pay"])
    if rule == "conservation":
        previous, short, long, first, second, tips = inputs
        producer, author, issued = block_awards(first, 0)
        after_first = previous * 100000 + issued
        after_second = after_first + block_awards(second, 0)[2]
        return values([producer, author, issued, after_first, after_second, (previous + 2) * 100000,
                       short * 100000, long * 100000, block_awards(5000000000, tips)[0], 100000 + tips])
    if rule == "opening":
        return opening(inputs)
    if rule == "big_layout":
        layers, before, after, h, width, old, fields, manifest, ops = inputs
        slots = layers * (after - before)
        words_per_slot = 3 * h * width + h + 1
        child = old + slots * words_per_slot
        return values([slots, words_per_slot, child, child + old, child * 16384 + manifest * 4096,
                       fields + layers, ops <= edit_limits(Capacity(registrations=3)).operations])
    if rule == "widened_layout":
        mtp = replace(PRODUCTION.configs[-1], width=inputs[0])
        profile = PRODUCTION.reconfigure((*PRODUCTION.configs[:-1], mtp))
        words, tensors, fields, manifest = profile.bounds
        return values([words, tensors, fields, manifest, *layout_prices(profile)])
    if rule == "enrollment":
        return enrollment(inputs)
    if rule == "codec":
        return codec(inputs)
    if rule == "activity":
        return activity(*inputs)
    if rule == "delivery":
        return delivery(*inputs)
    raise AssertionError(rule)


@cache
def key():
    return TestKey(digest(40), digest(41))


def fixture_grant(limit):
    return Grant(digest(1), digest(9), 0, key().public, limit, limit)


def continuous_locks(principal, start, count):
    grant = fixture_grant(principal)
    events = ()
    amount = required_bond(5000000000, 0)
    out = []
    for h in range(start, start + count):
        parent = Backing(grant, 0)
        if events and events[0].due == h:
            grant, events = mature_return(grant, events, events[0], h)
        header = score_header(h, grant.owner, bond=amount)
        proof = MiningProof(grant.id, key().witness(header.net, "score-attest", header.prefix + grant.id))
        try:
            grant, events = lock(header, proof, 5000000000, 0, parent, Backing(grant, 0), events)
            out.extend(values([grant.free, grant.locked, events[-1].due]))
        except ValueError:
            out.append("reject")
    return out


def filing(mismatch, tips, height_delta):
    grant = fixture_grant(20000400044)
    amount = required_bond(5000000000, tips)
    original = score_header(509, grant.owner, bond=amount)
    replacement = score_header(509 + height_delta, grant.owner, rows=0, parent=original.parent)
    proof = MiningProof(grant.id, key().witness(original.net, "score-attest", original.prefix + grant.id))
    try:
        result = settle_filing(original, digest(61), proof, 5000000000, tips, replacement, digest(62),
                               digest(7), mismatch, Backing(grant, 0), Backing(grant, 0), ())
    except ValueError:
        return ["reject"]
    report = result.reporter_credit
    return values([result.grant.free, 0 if report is None else report[-1],
                   None if report is None else report[0], result.burned if mismatch else 0,
                   result.deposit_return, 0 if mismatch else result.burned])


def grant_history(at, pin, collect_at, closed):
    remaining, history = 2000000, []
    for h in range(1, at + (closed >= 0)):
        loss = 1000000 if h in (100, collect_at) else 0
        remaining -= loss
        history.append(GrantExposurePoint(h, remaining if closed <= 0 or h < closed else None,
                                          loss, remaining if h == closed else None))
    return grant_exposure(digest(9), 2000000, 1, at, pin, history)



def enrollment(inputs):
    specs, funds, actions, *custom = inputs
    trial_rules = TrialRules(register=custom[0] if custom else 2)
    state = RegistrationState({digest(owner): Account(balance) for owner, balance in funds}, {})
    terms = AdmissionRules(stamp_bits=0, structure_bits=0, free_bits=0)
    contexts, records = {}, []
    for start, author, sponsor, hidden, expected, col, auth in specs:
        trial = open_trial(start, 100 if start >= 101 else 0, trial_rules)
        ctx = TrialContext(trial, b"\x04" + bytes(7), digest(1), digest(2), digest(3), Capacity(), state, terms)
        contexts[start] = ctx
        declared = declaration(trial.anchor_height, (Region(PRODUCTION.ordinals[HEAD], ((0, 1), (col, col + 1))),))
        records.append(Commitment(ctx.net, ctx.anchor, start, trial.j, ctx.rules, ctx.pool,
                                  digest(author), digest(sponsor or author), digest(hidden), None,
                                  None if expected is None else digest(expected), declared,
                                  registration_fee(trial, 1, False, terms), 0, bytes([auth]),
                                  None if sponsor is None else b"s"))
    def frame_vector_rows(height, originals, contexts):
        # These state-machine vectors bind one-byte authority markers into their IDs.
        # Frame equivalent proofs and then restore the vector IDs for settlement.
        def proof(marker):
            return V1 + b"\0\0\1\0" + marker + bytes(3372)

        encoded = [replace(row, auth=proof(row.auth),
                           sponsor=proof(row.sponsor) if row.sponsor is not None else None) for row in originals]
        by_id = {wire.id: row for wire, row in zip(encoded, originals, strict=True)}
        return tuple(by_id[wire.id] for wire in frame(height, encoded, contexts))

    saved, out = {}, []
    for command, height, *args in actions:
        if command == "save":
            saved[height] = state
        elif command == "restore":
            state = saved[height]
        elif command == "enroll":
            try:
                result = enroll_at(height, [records[i] for i in args[0]], contexts, state,
                                   frame_rows=frame_vector_rows)
            except ValueError:
                out.append("framing")
                continue
            state = result.state
            out.extend(values([result.burned, len(result.registered), *(row.commit.id.hex() for row in result.registered)]))
        elif command == "finish":
            state, forfeits = finish_registrations(state, height, [records[i].id for i in args[0]],
                                                   transition=len(args) > 1 and args[1])
            out.extend(values([len(forfeits), *sorted(row.commit.id.hex() for row in forfeits)]))
        else:
            assert command == "select"
            entries = [records[i].id for i in args[0]]
            seed = digest(99)
            if args[2]:
                index = {entry.commit.id: entry for entry in state.live}
                if all(ident in index for ident in entries):
                    entries.sort(key=lambda ident: priority(index[ident], seed))
            try:
                selected_root = root(entries)
                select(state.live, entries, seed, selected_root, contexts[height], 9, digest(args[1]),
                       live=Capacity(), last_structure=0)
                out.append(selected_root.hex())
            except ValueError as error:
                out.append(str(error))
    return out



def opening(inputs):
    salt, draw, raw_payload, mutations = inputs
    salt, draw, payload = digest(salt), digest(draw), raw_payload.encode("utf-8")
    author, installed = key().account, key().rule
    net, anchor, start, trial = b"\x04" + bytes(7), digest(1), 1, 0
    payload_id = H("edit-payload", payload)
    hidden = hide_payload(net, anchor, start, trial, author, salt, payload_id)
    declared = declaration(0, (Region(PRODUCTION.ordinals[HEAD], ((0, 1), (0, 1))),))
    commit = Commitment(net, anchor, start, trial, digest(2), digest(3), author, author,
                        hidden, None, None, declared, 0, 0, b"")
    commit = replace(commit, auth=Reader(key().authority(net, "commit-sign", commit.core, initial=False)).blob(32768))
    reveal = Reveal(net, anchor, start, trial, commit.id, author, draw, salt, payload_id, len(payload), 0, b"")
    reveal = replace(reveal, auth=Reader(key().authority(net, "reveal-sign", reveal.core, initial=False)).blob(32768))
    row = Registered(commit, 1, 18, None)
    authority = RegistrationState({author: Account(0, installed)}, {})
    out = []
    for case in mutations:
        opened = {
            "wrong_salt": replace(reveal, salt=digest(17)),
            "signed_id": replace(reveal, commit=digest(17)),
            "author": replace(reveal, author=digest(17)),
            "wrong_start": replace(reveal, start=2),
            "wrong_length": replace(reveal, length=reveal.length + 1),
        }.get(case, reveal)
        derived = digest(17) if case == "changed_draw" else draw
        actual = payload + b"!" if case == "different_recipe" else payload
        declaration_bytes = declared.raw + b"!" if case == "different_declaration" else declared.raw
        try:
            check_opening(opened, row, derived, derived, actual, declaration_bytes, authority, 18)
            out.append("ok")
        except ValueError:
            out.append("reject")
    return out



def codec(inputs):
    network, fork, start, trial, anchor, author, salt, payload, signed, draw, expected, rules, pool, seed = inputs
    net = network.to_bytes(4, "little") + fork.to_bytes(4, "little")
    anchor, author, salt, payload, signed, draw, expected, rules, pool, seed = map(
        digest, [anchor, author, salt, payload, signed, draw, expected, rules, pool, seed])
    hidden = hide_payload(net, anchor, start, trial, author, salt, payload)
    declared = declaration(0, (Region(0, ((0, 1), (0, 1))),))
    commit = Commitment(net, anchor, start, trial, rules, pool, author, author, hidden, None, expected,
                        declared, 0, 0, b"x")
    reveal = Reveal(net, anchor, start, trial, signed, author, draw, salt, payload, 76, 0, b"")
    register_order = priority(Registered(commit, start, start + 17, None), seed)[1]
    body = V6 + bytes(5)
    prefix = V6 + net + bytes(564)
    header = prefix + bytes(17)
    score_core = prefix + digest(187)
    return [hidden.hex(), commit.core.hex(), commit.core_id.hex(), H("commit-stamp", commit.core).hex(),
            register_order.hex(), reveal.core.hex(), H("reveal-core", reveal.core).hex(),
            H("block-body", body).hex(), H("block-header", header).hex(), H("score-core", score_core).hex(),
            root([commit.id, signed]).hex(), commit.id.hex()]


def base_model(profile=PRODUCTION):
    model = Model(profile)
    for name, coord in [(EMBED, (0, 0)), (NORM, (0,)), (HEAD, (16, 0))]:
        model = with_words(model, name, ((coord, ONE),))
    return model


def activity(gain, enabled):
    cfg = PRODUCTION.configs[3]
    config = replace(cfg, slots=tuple((slot, slot < enabled) for slot, _ in cfg.slots))
    profile = PRODUCTION.reconfigure((*PRODUCTION.configs[:3], config, *PRODUCTION.configs[4:]))
    model = base_model(profile)
    for part in ("gate", "up", "down"):
        model = with_words(model, "layers.3.mlp.experts.0." + part + "_proj.weight", (((0, 0), ONE),))
    names = [("layers.3.post_attention_layernorm.weight", ((0,), gain)),
             ("layers.3.mlp.gate.weight", ((0, 0), ONE)),
             ("layers.3.mlp.gate.e_score_correction_bias", ((0,), ONE)),
             ("layers.3.hc_ffn_base", ((0,), ONE)), ("layers.3.hc_ffn_base", ((8,), ONE))]
    for name, word in names:
        if word[1]:
            model = with_words(model, name, (word,))
    return values([scoring_coefficients(model)])


def delivery(offset, operations):
    before = base_model()
    if offset:
        before = with_words(before, HEAD, tuple(((0, c), ONE) for c in range(4)))
    after = before
    checked_ops, col = [], 0
    for tag, length, left, right in operations:
        rows = left if tag == 1 else 1
        after = with_words(after, HEAD, tuple(((row, c), 0 if tag == 3 else 0x40000000)
                                              for row in range(rows) for c in range(col, col + length)))
        region = Region(PRODUCTION.ordinals[HEAD], ((0, rows), (col, col + length)))
        col += length
        if tag == 1:
            op = Op(1, region, (ONE,) * left, right=(ONE,) * right, rank=1, scale=0x40000000)
        elif tag == 2:
            source = Region(PRODUCTION.ordinals[HEAD], ((12, 13), (0, length)))
            source_words = tuple(((12, c), 0x40000000) for c in range(length))
            before = with_words(before, HEAD, source_words)
            after = with_words(after, HEAD, source_words)
            op = Op(2, region, src=source)
        else:
            op = Op(tag, region, (0x40000000,) * length if tag == 0 else ())
        checked_ops.append(op)
    comparison = ComparisonDelivery(1, digest(1), tuple(checked_ops))
    return values(astuple(useful_delivery(before, (before, after), (comparison,), 10)))


def generated():
    return [dict(name=name, rule=rule, inputs=inputs, outputs=reproduce(rule, inputs))
            for name, rule, inputs in cases()]


class SharedVectorTests(unittest.TestCase):
    def test_checked_in_python_outputs(self):
        actual = generated()
        expected = json.loads(FIXTURE.read_text())
        self.assertEqual(len({entry["name"] for entry in actual}), len(actual))
        self.assertEqual(len(actual), len(expected))
        for row, checked in zip(actual, expected, strict=True):
            with self.subTest(row["name"]):
                self.assertEqual(row, checked)

    def test_v6_wire_digests_match_spec(self):
        _, _, inputs = next(case for case in cases() if case[0] == "v6_codec_salt_33")
        outputs = codec(inputs)
        self.assertEqual([outputs[i] for i in [0, 2, 3, 4, 6, 7, 8, 9]], [
            "777f69e8e36d3ac4b14cdd00e897dc7632c1299c9e7d20dd37c6074c58c558a5",
            "6e006592ffb9c98247baa91ec338c767b680b2188d395014b4b212db43570037",
            "9e3b3f684352edbd0043761a7fbc556e14f236ebb2105917e1376ff78d5ee833",
            "a99a196eed7c4d5a82e498a08a9f95490afb9228aeddd35a73d6be4db6639b9b",
            "90bf126a715dca822e9f8acd45c49d64a8906a5788fb31146ad9f3076f93af42",
            "a2bda5f4a36876ec904abd957665354b88f1c5a9ff6313cc9b160ebfda2108f1",
            "8ab4f8b67aa00697f4edf8dba2cbe92530ca25c6ae9f40c1b0ea176febb01276",
            "ce527d9f08416b6b3386813f968acf9cc6dddac25a47b21381704cab19fc0a50",
        ])


if __name__ == "__main__":
    if sys.argv[1:] == ["--write"]:
        FIXTURE.write_text("[\n" + ",\n".join("  " + json.dumps(row) for row in generated()) + "\n]\n")
    else:
        unittest.main()
