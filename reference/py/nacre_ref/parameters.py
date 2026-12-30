"""06. Assemble the prepared and active owner tables and verify their complete encoding."""
from functools import cache
from pathlib import Path
from types import MappingProxyType
from .nbe import H, Reader, V1, require, seq, string, u8, u128, varint
from .trace_paths import definition_document as document

SPEC = Path(__file__).resolve().parents[3] / "spec"
PUZZLE = dict(InitialWork=8, WorkMin=1, Segments=4, Steps=32, StampBits=8, FreeBits=1)
COUNTS = {4: 20, 5: 18, 6: 56, 7: 29, 8: 29, 9: 3, 10: 11, 14: 10}
WORK_FIELDS = ("Median", "BlockDrift", "BlockMillis", "WorkMemory", "InitialWork", "WorkMin", "WorkMax")
HISTORICAL_WORK_FIELDS = tuple("WorkWindow" if name == "WorkMemory" else name for name in WORK_FIELDS)


def rows(text, header="Name"):
    """Read just the contiguous table with this first column."""
    lines = iter(text.splitlines())
    require(any(line.startswith(f"| {header} |") for line in lines), f"missing {header} table")
    require(next(lines, "").startswith("|---"), "table separator")
    for line in lines:
        if not line.startswith("|"):
            break
        require(line.endswith("|"))
        yield [x.strip() for x in line[1:-1].split("|")]


def table_source(i):
    """The text that owns file i's table rows. The table follows the current 06;
    the prepared replay keeps its earlier 06 definition bytes."""
    return (SPEC / "06-consensus.md").read_bytes() if i == 6 else document(i)


def inventory(*, active=False):
    owner = table_source(6).decode().split("### Shared parameter table\n", 1)[1]
    result = {}
    for i, count in COUNTS.items():
        units = {}
        if i in (4, 7):
            index = owner.split(f"### {i:02} index\n", 1)[1]
            for unit, groups in rows(index, "Unit"):
                for group in groups.split(", "):
                    name, value = group.split()
                    require(name not in units)
                    units[name] = unit, int(value)
            require(len(units) == count)
        if i == 5:
            records = list(rows(owner, "File | Name")) + list(rows(owner.split("### Policy 1 registry delta", 1)[1], "File"))
        elif i == 6:
            records = rows(owner.split("### 06 parameters\n", 1)[1])
        else:
            records = rows(table_source(i).decode().rsplit("Parameters\n", 1)[1])
        for fields in records:
            if i == 5:
                file, name, value, low, high, unit = fields[:6]
                if name == "OutcomeEnabled":
                    require(value == "0 prepared, 1 active")
                    value = int(active)
                require(file == "05")
                lo, hi = int(low), int(high)
            else:
                name, value, bounds, unit = fields[:4]
                if units:
                    unit, expected = units[name]
                    require(int(value) == expected)
                if "–" in bounds:
                    lo, hi = map(int, bounds.split("–"))
                else:
                    require(bounds in ("fixed", value))
                    lo = hi = int(value)
            if (i, name) == (6, "Version") and active:
                value = lo = hi = 7
            require((i, name) not in result and lo <= int(value) <= hi)
            require(name.isascii() and unit.isascii() and name and unit)
            result[i, name] = (int(value), lo, hi, unit)
        require(sum(f == i for f, _ in result) == count, f"owner rows {i}")
    validate(result)
    return result


@cache
def defaults():
    return MappingProxyType(inventory())


OUTCOME_FLAG = (5, "OutcomeEnabled")
BLOCK_VERSION = (6, "Version")
ENABLEMENT_ROWS = frozenset((OUTCOME_FLAG, BLOCK_VERSION))
# The 07 AuthorVesting flag exists only as a fixed row of the 16 founding
# profile; no legacy or plain table carries it.
VESTING_FLAG = (7, "AuthorVesting")


# The two 04 growth charge rows; the 160-row legacy schema predates them.
GROWTH_ROWS = frozenset(((4, "GrowthCells"), (4, "GrowthCellsPerTick")))


def _historical_work(rows):
    rows = dict(rows)
    del rows[6, "WorkMemory"]
    rows[6, "WorkWindow"] = (120, 32, 2016, "blocks")
    return rows


@cache
def schema(active=False, legacy=False, *, historical=False):
    rows = inventory(active=active)
    if historical or legacy:
        rows = _historical_work(rows)
    if legacy:
        rows = {key: value for key, value in rows.items()
                if (key[0] != 5 or not key[1].startswith("Outcome")) and key not in GROWTH_ROWS}
    return MappingProxyType(rows)


def windowed(data):
    """Whether an authenticated table carries the windowed work row of an earlier origin."""
    return u8(6) + string("WorkWindow") in data


def author_vesting(settings):
    """Only the founding profile vests edit-author awards in lots."""
    return settings.get(VESTING_FLAG, (0,))[0] == 1


def decode(data, *, legacy=False, founding=False, historical=False):
    """Validate a table under the schema selected by its authenticated origin.

    legacy: the 160-row schema without answer or growth rows. founding: the 193-row
    16 founding profile. Otherwise the 176-row prepared or active table.
    historical selects the windowed work row for an earlier prepared or founding origin."""
    r = Reader(data, 2097152)
    r.version()
    require(not (legacy and founding), "parameter selector")
    count = 193 if founding else 160 if legacy else 176
    require(founding or len(data) == (10911 if legacy else 12084), "parameter table shape")
    require(r.count(count, 53) == count, "parameter row count")
    result = {}
    previous = b""
    for _ in range(count):
        start = r.pos
        key = r.uint(1), r.string(64)
        raw = r.data[start:r.pos]
        require(previous < raw and key not in result, "parameter row order")
        previous = raw
        result[key] = r.uint(16), r.uint(16), r.uint(16), r.string(64)
    r.finish()
    active = result.get(OUTCOME_FLAG, (0,))[0] == 1
    if founding:
        terms = {key: result.get((7, key), (None,))[0] for key in MONEY_BOUNDS}
        # The production or tiny upgrade rows; the exact profile check selects which.
        tiny = all(result.get(key, (None,))[0] == value for key, value in TINY_UPGRADE_TERMS.items())
        expected = founding_settings(tiny=tiny, money=terms)
        if historical:
            expected = _historical_work(expected)
    else:
        expected = schema(active, legacy, historical=historical)
    require(result.keys() == expected.keys()
            and all(v[1:] == expected[k][1:] for k, v in result.items()), "parameter schema")
    validate(result)
    return result


DEFAULT_ID = "33dd59090255bfe5347f25c37812912783b439712d70837ab92cfad835ed3b03"
TINY_ID = "4127c1db83e2135c6b1744f766061f4a497fd09b4eaef9fc98107f8b17f03fe7"


def validate(settings):
    for (file, name), (value, low, high, unit) in settings.items():
        require(0 <= low <= value <= high < 2**128 and 0 < len(name) <= 64
                and 0 < len(unit) <= 64, "parameter range")
    def owner(i):
        return {key: v[0] for (f, key), v in settings.items() if f == i}

    edit, exam, c, r, tx = map(owner, range(4, 9))
    enabled = exam.get("OutcomeEnabled", 0)
    require((c["Version"], enabled) in ((6, 0), (7, 1), (8, 0)), "mixed outcome profile")
    if enabled or c["Version"] == 8:
        require((c["SampleNumerator"], c["SampleDenominator"], c["SampleMin"]) == (1, 32, 1),
                "outcome sample settings")
    require(("WorkMemory" in c) != ("WorkWindow" in c), "work schema")
    require(c["WorkMin"] <= c["InitialWork"] <= c["WorkMax"]
            and c["Median"] % 2
            and c["BlockDrift"] >= (c["Median"] // 2 + 1) * c["BlockMillis"], "work bounds")
    if "WorkWindow" in c:
        require(c["WorkWindow"] >= c["Median"], "work window")
    else:
        require(c["WorkMemory"] == 11, "work memory")
    require(c["RegisterBlocks"] + exam["ExamDelay"] + c["K"] + 2 <= c["TrialBlocks"]
            and c["RegisterBlocks"] * c["Registrations"] >= c["Winners"] >= 1
            and c["Floor"] <= c["InitialTarget"] <= c["TargetMax"], "trial bounds")
    require(0 < c["DeliveryDown"] < c["DeliveryUp"] <= c["DeliveryWindow"]
            and c["UnbondedBudget"] <= c["ScoreUnit"], "delivery bounds")
    require(c["SampleNumerator"] <= c["SampleDenominator"] and c["Finality"] < r["Maturity"]
            and c["Retain"] >= max(r["Maturity"], c["Finality"] + 1, c["TrialBlocks"] + c["Finality"]),
            "verification bounds")
    require(tx["ExamPosts"] <= 8 and tx["ExamPostBytes"] <= tx["SignedTxBytes"]
            and c["MessageLimit"] >= 1048646 and tx["TxUnits"] == 8000000
            and owner(10)["lock_in_threshold"] == 90 and owner(14)["dispute_window"] == 16,
            "cross-file bounds")
    require(r["BaseMin"] <= r["BaseInitial"] <= r["BaseMax"] and r["FeeLimit"] == 2*r["FeeTarget"])
    a, d = r["ReporterNumerator"], r["ReporterDenominator"]
    require(0 < a < d <= r["ScoreBond"] and r["BondFactor"] * (d - a) > d, "bond coverage")
    # First-use Single(Hybrid) commitment and opening, one write and one pair.
    authority = 2 + 1 + 1 + 1986 + 1 + 3374
    commit = 244 + 40 + 2 + authority + 1
    reveal = 230 + 2 + authority
    body = 7 + 216 + 2 + len(varint(c["Segments"])) + 32*c["Segments"] + 1 + reveal + 56 + 70984
    if c["Version"] == 8:
        commit += 33 + authority
        body += 2 + 84672 - 70984
    require(authority <= c["AuthorityBytes"] and 3997 <= c["HeaderBytes"]
            and commit <= c["CommitBytes"] and commit+1 <= c["RegistrationBytes"]
            and reveal <= c["RevealBytes"]
            and body <= c["BodyBase"] + 1048576 + c["RegistrationBytes"]
            and edit["TextBytes"] >= 4 and 76 <= c["PayloadUnit"], "minimum improvement")


def encoded_rows(settings):
    return sorted(u8(i) + string(key, 64) + u128(value) + u128(low) + u128(high) + string(unit, 64)
                  for (i, key), (value, low, high, unit) in settings.items())


FOUNDING_FIXED = {
    (6, "CoveragePage"): (4, "entries"),
    (7, "AuthorVesting"): (1, "flag"),
    (7, "ReviewBlocks"): (2016, "blocks"),
    (7, "VestStep"): (4383, "blocks"),
    (7, "VestSteps"): (6, "entries"),
    (8, "SafetyCommits"): (4, "transactions"),
    (8, "SafetyOpens"): (1, "transactions"),
    (8, "SafetyLifetime"): (32, "blocks"),
    (10, "UpgradeBootstrap"): (52560, "blocks"),
    (10, "UpgradeStreak"): (3, "windows"),
    (14, "StableMax"): (4032, "blocks"),
}
TINY_UPGRADE_TERMS = {(10, "UpgradeBootstrap"): 0, (10, "UpgradeStreak"): 1}
# The six founding money values (16 Founding amounts), each bound once with
# low = high = value. A founding table accepts no other money.
FOUNDING_MONEY = dict(SafetyFundBps=100, SafetyFinderBps=2500, FinderMinimum=1000000,
                      RepairPayment=2000000, AuthorPledge=4000000, ReporterPrincipal=1000000)
MONEY_BOUNDS = {key: (value, value) for key, value in FOUNDING_MONEY.items()}
FOUNDING_TERMS = frozenset(FOUNDING_FIXED) | {(7, key) for key in MONEY_BOUNDS}


def self_report_bound(money):
    """The joint constraint alone: max(FinderMinimum, bp(AuthorPledge,
    SafetyFinderBps)) + RepairPayment < AuthorPledge. founding_settings also
    requires every bound value."""
    pledge = money["AuthorPledge"]
    finder = max(money["FinderMinimum"], pledge * money["SafetyFinderBps"] // 10000)
    return finder + money["RepairPayment"] < pledge


def founding_settings(*, tiny=False, money, initial_work=None):
    """The founding table settings of one profile and its six money terms.

    initial_work: the production InitialWork measured at founding (06 Network
    measurements), None for the reference value. It changes only that row,
    within its range and WorkMin..=WorkMax; the tiny profile takes none."""
    require(money.keys() == MONEY_BOUNDS.keys(), "founding money terms")
    require(initial_work is None or (not tiny and type(initial_work) is int), "founding initial work")
    settings = inventory()
    _, _, _, unit = settings[BLOCK_VERSION]
    settings[BLOCK_VERSION] = (8, 8, 8, unit)
    for key, value in (PUZZLE.items() if tiny else ()):
        _, low, high, unit = settings[6, key]
        settings[6, key] = (value, low, high, unit)
    if initial_work is not None:
        _, low, high, unit = settings[6, "InitialWork"]
        require(low <= initial_work <= high, "founding initial work")
        settings[6, "InitialWork"] = (initial_work, low, high, unit)
    additions = FOUNDING_FIXED.copy()
    for key, value in money.items():
        low, high = MONEY_BOUNDS[key]
        require(type(value) is int and low <= value <= high, "founding money value")
        additions[7, key] = value, "basis-points" if key.endswith("Bps") else "units"
    require(self_report_bound(money), "founding self-report bounds")
    require(settings[6, "Finality"][0] < additions[7, "ReviewBlocks"][0], "review finality")
    if tiny:
        # The tiny profile serves test networks only: no upgrade bootstrap
        # period and a lock after one qualifying window.
        additions.update({key: (value, additions[key][1]) for key, value in TINY_UPGRADE_TERMS.items()})
    for key, (value, unit) in additions.items():
        settings[key] = (value, value, value, unit)
    require(len(settings) == 193, "founding parameter count")
    validate(settings)
    return settings


def founding_table(*, tiny=False, money, initial_work=None):
    return V1 + seq(encoded_rows(founding_settings(tiny=tiny, money=money, initial_work=initial_work)), 8192)


def founding_initial_work(settings, tiny):
    """The production InitialWork a decoded founding table commits, None on
    the tiny profile, whose table admits only its fixed overrides."""
    return None if tiny else settings[6, "InitialWork"][0]


def is_founding_profile(settings, *, tiny, money):
    """Whether decoded founding settings are exactly the profile's table:
    the reference rows, the six money terms and, on production, the
    committed InitialWork."""
    try:
        expected = founding_settings(tiny=tiny, money=money, initial_work=founding_initial_work(settings, tiny))
    except ValueError:
        return False
    return settings == expected


def table(*, puzzle=None, active=False):
    settings = inventory(active=active)
    records = encoded_rows(settings)
    default = V1 + seq(records, 8192)
    require(len(default) == 12084 and default[:4] == bytes.fromhex("0100b001"), "06 parameter table shape")
    if not active:
        require(H("parameters", default).hex() == DEFAULT_ID, "06 parameter fixture mismatch")
    if puzzle:
        require(puzzle.keys() <= PUZZLE.keys(), "unknown puzzle setting")
        for key, value in puzzle.items():
            _, low, high, unit = settings[6, key]
            require(low <= value <= high)
            settings[6, key] = value, low, high, unit
        validate(settings)
        records = encoded_rows(settings)
    raw = V1 + seq(records, 8192)
    if puzzle == PUZZLE and not active:
        require(H("parameters", raw).hex() == TINY_ID, "tiny ID")
    return raw
