"""Chemical arithmetic and physics quantities for generator 1."""

from dataclasses import dataclass

from ..outcome import FamilyNotImplemented
from .api import (Answer, BoundedStreams, BuildCounters, CheckContext, Counter, Fail, FamilyState,
                  InputSink, InvalidRules, Job, Pass, StageCounters, Turn, TurnResult)
from .math import I64_MAX, I64_MIN, checked_i64, checked_integer, reduce_rational
from .notation import integer_list, write_prompt
from .stream import P, S, U


_PHYSICS_ANSWER_FIELDS = 22


@dataclass(frozen=True, slots=True)
class _Quantities(FamilyState):
    context: CheckContext
    fields: tuple[int, ...]


def generate(job: Job, streams: BoundedStreams, sink: InputSink, counters: BuildCounters) -> FamilyState:
    family = job.key.family
    if job.key.generator != 1 or family not in (14, 15):
        raise FamilyNotImplemented(job.key)
    p = 3 + job.key.level
    field_count = 4 if family == 14 else p + 10
    # Flat fields, their tuple assembly and the local draw intermediates.
    counters.record_work(field_count + 8, 2 * field_count)
    if field_count > job.reservations.words - counters.snapshot()[Counter.WORDS]:
        raise InvalidRules("generated job words bound")

    if family == 14:
        x = P(streams, 10 * p)
        y = checked_integer(job, 2 * P(streams, x + 1))
        z = U(streams, x + 1)
        g = P(streams, 100 * p)
        fields = x, y, z, g
    else:
        u, a, t, voltage = S(streams, 99), S(streams, 99), P(streams, 10 * p), P(streams, 99)
        fields = (u, a, t, voltage, *(P(streams, 99) for _ in range(p)),
                  P(streams, 99), P(streams, 99), S(streams, 99),
                  S(streams, p), S(streams, p), S(streams, p))
    write_prompt(job, fields, sink)
    return _Quantities(job.check_context, fields)


def _chemical_fields(state: _Quantities, counters: StageCounters, live: int) -> tuple[int, ...]:
    context = state.context
    x, y, z, g = state.fields
    water = checked_integer(context, y // 2)
    carbon_oxygen = checked_integer(context, 2 * x)
    product_oxygen = checked_integer(context, carbon_oxygen + water)
    oxygen_twice = checked_integer(context, product_oxygen - z)
    # One fuel unit fixes both products. Only the oxygen coefficient can
    # have a denominator, so its parity fixes the least integral scale.
    fuel = 2 if oxygen_twice & 1 else 1
    oxygen = oxygen_twice if fuel == 2 else oxygen_twice // 2
    carbon_dioxide = checked_integer(context, fuel * x)
    water = checked_integer(context, fuel * water)

    carbon_mass = checked_integer(context, 12 * x)
    oxygen_mass = checked_integer(context, 16 * z)
    carbon_hydrogen_mass = checked_integer(context, carbon_mass + y)
    fuel_mass = checked_integer(context, carbon_hydrogen_mass + oxygen_mass)
    carbon_dioxide_mass = checked_integer(context, 44 * x)
    mass_numerator = checked_integer(context, carbon_dioxide_mass * g)
    twice_z = checked_integer(context, 2 * z)
    state_numerator = checked_integer(context, twice_z - y)
    return (
        checked_i64(fuel), checked_i64(oxygen), checked_i64(carbon_dioxide), checked_i64(water),
        *reduce_rational(context, mass_numerator, fuel_mass, counters, live_cells=live),
        *reduce_rational(context, state_numerator, x, counters, live_cells=live),
    )


def _physics_fields(state: _Quantities, counters: StageCounters, live: int) -> tuple[int, ...]:
    context = state.context
    u, a, t, voltage, *resistances, m, n, v, i, j, k = state.fields
    resistance = 0
    for value in resistances:
        resistance = checked_integer(context, resistance + value)

    twice_u = checked_integer(context, 2 * u)
    acceleration_time = checked_integer(context, a * t)
    twice_mean_velocity = checked_integer(context, twice_u + acceleration_time)
    twice_displacement = checked_integer(context, twice_mean_velocity * t)
    first_momentum = checked_integer(context, m * u)
    second_momentum = checked_integer(context, n * v)
    momentum = checked_integer(context, first_momentum + second_momentum)
    mass = checked_integer(context, m + n)
    length_power = checked_integer(context, i + k)
    twice_i = checked_integer(context, 2 * i)
    time_power = checked_integer(context, j - twice_i)
    return (
        *reduce_rational(context, twice_displacement, 2, counters, live_cells=live), 0, 1, 0, 0,
        *reduce_rational(context, voltage, resistance, counters, live_cells=live), 0, 0, 0, 1,
        *reduce_rational(context, momentum, mass, counters, live_cells=live), 0, 1, -1, 0,
        checked_i64(i), checked_i64(length_power), checked_i64(time_power), 0,
    )


def check(context: CheckContext, turn: Turn, state: FamilyState, counters: StageCounters) -> TurnResult:
    family = context.key.family
    if context.key.generator != 1 or family not in (14, 15):
        raise FamilyNotImplemented(context.key)
    if not isinstance(state, _Quantities) or state.context is not context:
        raise InvalidRules("generated quantities state belongs to a different job")
    if not isinstance(turn, Answer):
        return Fail()

    arity = 8 if family == 14 else _PHYSICS_ANSWER_FIELDS
    live = len(state.fields) + 1 + 2 * _PHYSICS_ANSWER_FIELDS + 32
    counters.record_work(live, 0)
    submitted = integer_list(context, turn.text, arity, I64_MIN, I64_MAX)
    counters.record_work(live, arity + (3 + context.key.level if family == 15 else 0))
    expected = (_chemical_fields(state, counters, live) if family == 14
                else _physics_fields(state, counters, live))
    return Pass() if submitted == expected else Fail()
