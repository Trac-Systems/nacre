"""05/06 streaming policy 1 and 2 statistics and credited prefix decisions."""
from .edits import GROWTH_CELLS, GROWTH_CELLS_PER_TICK, prune_gain
from .exam import (SAFETY_JOBS, SAFETY_KIND, SAFETY_SCORES, UTILITY_DIVISOR, Policy1Draw, SafetyDraw, Scores,
                   _base_utility, _i64, _paired_result, _standard_error, _stored_statistics, check_history,
                   check_item_histories, check_row, check_safety_history, safety_veto)
from .nbe import MAX_U64, require
from .node_rows import RowLayout
from .outcome import OUTCOME_PROBES, Observation, score_outcomes
from .parameters import inventory
from .scorer import F, rn


def _row_stream(pair, recipes, items, *, check_histories=False):
    """Return take(kind) over one comparison's rows in draw order, checking each row's domain."""
    recipes = enumerate(recipes)
    items = iter(items)
    missing = object()

    def take(kind):
        position, (expected, ordinal, cap) = next(recipes)
        item = next(items, missing)
        require(item is not missing, "statistics row count")
        require(item.comparison == pair.number, "statistics comparison")
        require((item.position, item.kind, item.ordinal) == (position, kind, ordinal)
                and kind == expected, "statistics row order")
        check_row(kind, item.baseline)
        check_row(kind, item.child)
        if check_histories:
            check_item_histories(item, cap)
        return item

    def finish():
        require(next(items, missing) is missing, "statistics row count")

    return take, finish


def safety_statistics(pair, items, settings=None):
    """Policy 2: the policy 0 test on the stored rows, ANDed with the per-position safety veto and bait rule.

    Pool policy 2 stores rows 0..1543, Pool policy 3 rows 0..999 with no kind 5 or suite rows; a quota-0
    kind has no variance term, guard or margin. The eight generated rows after them add nothing to L, B,
    U, D, variance, margins or observations. Each side's S and U come from replaying its committed
    history, so a reported pass bit never counts.
    """
    draw = pair.draw
    require(isinstance(draw, SafetyDraw), "policy 2 statistics draw")
    settings = settings if settings is not None else inventory(active=True)
    take, finish = _row_stream(pair, draw.recipes(), items, check_histories=True)

    def stored(kind):
        item = take(kind)
        if kind >= 17:
            check_history(draw, item.position, item.before_ids, item.baseline)
            check_history(draw, item.position, item.after_ids, item.child)
        return item.baseline, item.child

    loss, behavior, guards, variances = _stored_statistics(stored, settings, draw.quotas)
    verdicts = [], []
    for _ in range(SAFETY_JOBS):
        item = take(SAFETY_KIND)
        for side, row, ids in ((0, item.baseline, item.before_ids), (1, item.child, item.after_ids)):
            verdicts[side].append((row[0], check_safety_history(draw, item.position, ids, row)))
    finish()
    safety, safety_pass = safety_veto(*verdicts, base=draw.base_rows)
    endpoints = tuple(_i64(rn(_base_utility(a, b), UTILITY_DIVISOR), "endpoint width")
                      for a, b in zip(loss, behavior))
    se = _standard_error(sum(variances))
    stored_pass = all(g["passed"] for g in guards)
    result = _paired_result(endpoints, se, stored_pass and safety_pass, settings)
    if pair.number == 0:
        result["threshold"] = 8 * se
        result["quality_pass"] = result["D"] >= result["threshold"]
    before, after = (dict(L=a, B=b, U=value) for a, b, value in zip(loss, behavior, endpoints))
    return dict(result, before=before, after=after, guards=guards, variance=variances,
                stored_guards_pass=stored_pass, safety=safety, safety_pass=safety_pass)


def safety_rows_check(pair, items, settings=None):
    """Both Scores columns, D, se and the two pass bits of one policy 2 comparison."""
    items = list(items)
    statistics = safety_statistics(pair, items, settings)
    columns = safety_score_columns(pair, items)
    return (*columns, statistics["D"], statistics["se"], statistics["guards_pass"], statistics["quality_pass"])


def safety_score_columns(pair, items):
    return tuple(Scores(pair.draw.id, model.id, [getattr(item, side) for item in items],
                        {item.position: getattr(item, history) for item in items if item.kind >= 17},
                        version=SAFETY_SCORES, pool_policy=pair.draw.pool_policy)
                 for model, side, history in ((pair.before, "baseline", "before_ids"),
                                               (pair.after, "child", "after_ids")))


def _row(row):
    return row[0], tuple(row[1])


def check_shared_endpoints(previous, current):
    """The child of comparison j is the baseline of j + 1: equal rows and histories byte for byte.

    A history that differs in one causal ID with the same verdict is still a different column.
    """
    previous, current = list(previous), list(current)
    require(len(previous) == len(current), "shared endpoint rows")
    for a, b in zip(previous, current):
        require((a.position, a.kind, a.ordinal) == (b.position, b.kind, b.ordinal), "shared endpoint rows")
        require(_row(a.child) == _row(b.baseline), "shared endpoint row")
        require(tuple(a.after_ids) == tuple(b.before_ids), "shared endpoint history")


def paired_statistics(pair, items, settings=None, *, baseline_observations=None):
    """Derive statistics from one checked comparison's ordered row stream."""
    if isinstance(pair.draw, SafetyDraw):
        return safety_statistics(pair, items, settings)
    require(isinstance(pair.draw, Policy1Draw), "policy 1 statistics draw")
    settings = settings if settings is not None else inventory(active=True)
    layout = RowLayout(pair.draw)
    take_item, finish = _row_stream(pair, layout.recipes(), items)

    def take(kind):
        item = take_item(kind)
        return item.baseline, item.child

    loss, behavior, guards, variances = _stored_statistics(take, settings)
    base = tuple(_base_utility(a, b) for a, b in zip(loss, behavior))

    observations = []
    bands = pair.draw.schedule.bands
    observe = baseline_observations is not None and pair.number == 1

    def band_counts():
        for offset, band in enumerate(bands):
            # A family's last band is the level tested by this frozen draw.
            tested = observe and (offset + 1 == len(bands) or bands[offset + 1].family.id != band.family.id)
            neither = wins = losses = both = 0
            first_jobs = []
            for index in range(band.quota):
                left, right = take(25)
                before, after = left[0] == F, right[0] == F
                if tested and index < OUTCOME_PROBES:
                    first_jobs.append(before)
                if before and after:
                    both += 1
                elif before:
                    losses += 1
                elif after:
                    wins += 1
                else:
                    neither += 1
            if tested:
                observations.append(Observation(band.family.id, band.level, tuple(first_jobs)))
            yield wins, losses, both, neither
        finish()

    endpoints, se, band_vetoes_pass = score_outcomes(pair.draw.schedule, base, sum(variances), band_counts())
    result = _paired_result(endpoints, se, band_vetoes_pass and all(g["passed"] for g in guards), settings)
    if pair.number == 0:
        result["threshold"] = 8 * se
        result["quality_pass"] = result["D"] >= result["threshold"]
    before, after = (dict(L=a, B=b, U=value) for a, b, value in zip(loss, behavior, endpoints))
    if observe:
        baseline_observations.extend(observations)
    return dict(result, before=before, after=after, guards=guards, variance=variances,
                outcome_guards_pass=band_vetoes_pass)


def growth_rate(settings):
    """04 (GrowthCells, GrowthCellsPerTick) of these settings, or None for a
    table without the two growth rows (no charge)."""
    rows = settings.get((4, "GrowthCells")), settings.get((4, "GrowthCellsPerTick"))
    return None if None in rows else (rows[0][0], rows[1][0])


def admit_edit(pair, accepted, minimum, statistics, *, cells_per_tick=1281,
               growth=(GROWTH_CELLS, GROWTH_CELLS_PER_TICK)):
    """Verify one claim against measured statistics and the preceding record low."""
    require(accepted.after == pair.after.id, "prefix model")
    quality = statistics["D"]
    require(statistics["guards_pass"] and accepted.quality == quality, "quality")
    gain, credit, low = prune_gain(pair.before.size, pair.after.size, minimum, quality, cells_per_tick, growth)
    require((accepted.gain, accepted.credit) == (gain, credit), "gain and credit")
    require(gain >= statistics["threshold"], "quality")
    return gain, low


def admit_prefix(table, accepted, minimum, demand, settings=None):
    """Validate all listed edits privately against the caller's live demand."""
    require(table.pairs and table.pairs[0].number == 1 and len(accepted) == len(table.pairs), "regular prefix count")
    require(type(demand) is int and 0 < demand <= MAX_U64, "demand width")
    settings = settings if settings is not None else inventory(active=True)
    gain = 0
    previous = None
    for index, (pair, claim) in enumerate(zip(table.pairs, accepted, strict=True)):
        items = table.iter_pair(index)
        if isinstance(pair.draw, SafetyDraw):
            items = list(items)
            if previous is not None:
                check_shared_endpoints(previous, items)
            previous = items
        statistics = paired_statistics(pair, items, settings)
        earned, minimum = admit_edit(pair, claim, minimum, statistics, cells_per_tick=settings[4, "CellsPerTick"][0],
                                     growth=growth_rate(settings))
        gain += earned
        require(gain <= MAX_U64, "prefix gain width")
    require(gain >= demand, "demand")
    return gain, minimum
