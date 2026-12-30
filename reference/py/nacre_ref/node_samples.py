"""Private forward-check prices, draws, and the optional durable choice journal."""
import os
import secrets
from bisect import bisect_right
from contextlib import contextmanager, nullcontext
from hashlib import sha256
from heapq import nlargest
from itertools import groupby
from pathlib import Path
from struct import iter_unpack

from .catalog import quotas as pool_quotas, stored_rows
from .consensus import Pending
from .exam import BASE_ROWS, SAFETY_BAIT, SAFETY_JOBS, SAFETY_POLICY, SafetyDraw
from .nbe import MAX_U64, MAX_U128, require, u64
from .parameters import defaults
from .scorer import Work



def groups(pool_policy=0):
    """Short loss, long loss, graded and generation strata: 940, 60, 512, 32; 932, 68, 0, 0 under Pool policy 3."""
    table = pool_quotas(pool_policy)
    return sum(table[:6]), table[6], sum(table[7:17]), sum(table[17:])


def bait_positions(base=BASE_ROWS):
    return tuple(base + i for i in SAFETY_BAIT)


def sampled_safety(base=BASE_ROWS):
    return tuple(base + i for i in range(SAFETY_JOBS) if i not in SAFETY_BAIT)


GROUPS = groups()
# Policy 2 keeps the four stored strata. Both bait rows are checked on every backed pair, and the
# other six safety rows form one more sampled stratum. Pool policy 3 keeps the four strata with two
# empty ones and moves the safety rows to 1000..1007; an empty stratum draws nothing.
BAIT_POSITIONS = bait_positions()
SAMPLED_SAFETY = sampled_safety()
FULL_CHECK = "all"
JOURNAL_VERSION = 1
_RECORD = b"NCS" + bytes((JOURNAL_VERSION,))
_INTENT = b"NCI" + bytes((JOURNAL_VERSION,))
_RECORD_BYTES = len(_RECORD) + 32 + 1 + 8 + 1 + 32


def quota(size, numerator, denominator, minimum):
    return min(size, max(minimum, (size * numerator + denominator - 1) // denominator))


def base_quotas(numerator, denominator, minimum, pool_policy=0):
    require(1 <= numerator <= denominator <= 1024 and 1 <= minimum <= 32, "sample bounds")
    return tuple(quota(size, numerator, denominator, minimum) for size in groups(pool_policy))


def word_bound(next_word):
    """Bounded draws from fresh uniform u64 words: discard words below 2^64 mod b, then take word mod b."""
    def randbelow(bound):
        require(type(bound) is int and 1 <= bound <= MAX_U64, "random bound")
        floor = (1 << 64) % bound
        while True:
            value = next_word()
            if type(value) is not int or not 0 <= value <= MAX_U64:
                raise OSError("random word")
            if value >= floor:
                return value % bound
    return randbelow


def private_words():
    return word_bound(lambda: secrets.randbits(64))


def sparse_draw(count, size, randbelow):
    """Partial Fisher–Yates over an implicit range, with independent bounded draws."""
    require(0 <= count <= size <= MAX_U64, "sample size")
    if count == size:
        return range(size)
    moved, selected = {}, []
    for first in range(count):
        offset = randbelow(size - first)
        if type(offset) is not int or not 0 <= offset < size - first:
            raise OSError("random bound")
        other = first + offset
        selected.append(moved.pop(other, other))
        if other != first:
            moved[other] = moved.pop(first, first)
    return sorted(selected)


def sample_base(randbelow, quotas):
    positions, start = [], 0
    for size, count in zip(GROUPS, quotas, strict=True):
        positions.extend(start + pos for pos in sparse_draw(count, size, randbelow))
        start += size
    return positions


def safety_quota(numerator, denominator, minimum):
    """The fraction and minimum on the six sampled safety rows: one row at defaults."""
    require(1 <= numerator <= denominator <= 1024 and 1 <= minimum <= 32, "sample bounds")
    return quota(len(SAMPLED_SAFETY), numerator, denominator, minimum)


def safety_prices(pair, check_load):
    """(mandatory, sample) work of one founding pair: two mandatory sides and two sample sides.

    Each pair is priced on its own two endpoints, even where it shares one with a neighbour.
    """
    from .node_price import mandatory_side, sample_side

    works = [Work(model) for model in (pair.before, pair.after)]
    quotas = base_quotas(1, 32, 1, pair.draw.pool_policy)
    mandatory = sum(mandatory_side(work, check_load=check_load) for work in works)
    sample = sum(sample_side(work, check_load=check_load, quotas=quotas) for work in works)
    require(0 <= mandatory <= MAX_U128 and 0 <= sample <= MAX_U128, "sample work overflow")
    return mandatory, sample


def sample_price(pair, quotas, bands, check_load, extra, safety=0):
    """Both endpoint layouts, with one packed load per endpoint."""
    from .node_price import safety_check

    terms = {}
    for band in bands:
        term = band.input_ids + band.output_ids, band.factor
        terms[term] = terms.get(term, 0) + quota(band.quota, 1, 32, 1)
    total = 0
    for model in (pair.before, pair.after):
        work = Work(model)
        total += work.check_endpoint(quotas, check_load=check_load)
        total += sum(count * (work.prefix(length) + extra * factor)
                     for (length, factor), count in terms.items())
        if safety:
            total += safety * safety_check(work)
    require(0 <= total <= MAX_U128, "sample work overflow")
    return total


def affordable_pairs(prices, limit, budget, auxiliary):
    """Return q for the most expensive pairs, irrespective of the subsequent draw."""
    require(1 <= limit <= 64 and 0 <= budget <= MAX_U128 and 0 <= auxiliary <= MAX_U128,
            "sample budget bounds")
    if auxiliary > budget:
        raise Pending("local check budget")
    remaining, count = budget - auxiliary, 0
    largest = nlargest(limit, prices)
    for charge in largest:
        if charge > remaining:
            break
        remaining -= charge
        count += 1
    if largest and not count:
        raise Pending("local check budget")
    return count


def minimum_reservation(prices, fixed):
    """The capacity for q = 1 when no pair fits: the costliest pair price plus all fixed work."""
    prices = tuple(prices)
    require(prices and all(type(x) is int and 0 <= x <= MAX_U128 for x in prices)
            and type(fixed) is int and 0 <= fixed <= MAX_U128, "sample budget bounds")
    total = max(prices) + fixed
    require(total <= MAX_U128, "sample work overflow")
    return total


def item_index(pair, position, rows, pairs):
    require(0 <= pair < pairs and 0 <= position < rows, "sample location")
    index = pair * rows + position
    require(index <= MAX_U64, "sample index overflow")
    return index


def strata_for(quotas, bands, safety=None, pool_policy=0):
    """Return each stratum's first position, size and sample quota.

    The policy 2 safety stratum adds its member positions: 1544, 1545 and 1548..1551
    (1000, 1001 and 1004..1007 under Pool policy 3).
    """
    require(safety is None or not bands, "mixed sample profiles")
    strata, first = [], 0
    for size, take in zip(groups(pool_policy), quotas, strict=True):
        strata.append((first, size, take))
        first += size
    strata.extend((band.first, band.quota, quota(band.quota, 1, 32, 1)) for band in bands)
    if safety is not None:
        members = sampled_safety(stored_rows(pool_policy))
        strata.append((members[0], len(members), safety, members))
    return strata


def _member(stratum, pos):
    first, _, _, *members = stratum
    return members[0][pos] if members else first + pos


def draw_sample(count, pairs, rows, strata, entropy):
    """q pair offsets without replacement, then for each in increasing order every stratum in order."""
    try:
        return tuple(item_index(pair, _member(stratum, pos), rows, pairs)
                     for pair in sparse_draw(count, pairs, entropy)
                     for stratum in strata
                     for pos in sparse_draw(stratum[2], stratum[1], entropy))
    except MemoryError as error:
        raise Pending("local sample memory") from error


def _valid_sample(indices, count, strata, rows, total):
    per_pair = sum(stratum[2] for stratum in strata)
    if type(indices) is not tuple or len(indices) != count * per_pair:
        return False
    last = -1
    for offset in range(0, len(indices), per_pair):
        if type(indices[offset]) is not int or not last < indices[offset] < total:
            return False
        start = indices[offset] // rows * rows
        for stratum in strata:
            first, size, take = stratum[:3]
            members = set(stratum[3]) if len(stratum) > 3 else range(first, first + size)
            for _ in range(take):
                index = indices[offset]
                if type(index) is not int or not start <= index < start + rows or index - start not in members \
                        or index <= last:
                    return False
                last = index
                offset += 1
    return True


def with_bait(plan, pairs, rows):
    """The sampled flat indices plus both bait rows of every pair, strictly increasing."""
    positions = bait_positions(rows - SAFETY_JOBS)
    bait = (item_index(pair, position, rows, pairs) for pair in range(pairs) for position in positions)
    return tuple(sorted({*plan, *bait}))


class ChoiceStore:
    """Optional disk journal in an operator-owned private directory.

    The write-ahead marker precedes entropy. A marked block with a missing
    or invalid choice requires a full check, even after an interrupted write.
    """

    def __init__(self, directory):
        if os.name == "nt":
            # Its privacy check, lock and directory syncs are POSIX calls.
            # Windows has no journal, which answers as a busy one does.
            raise Pending("local sample journal")
        self.directory = Path(directory)
        try:
            self.directory.mkdir(mode=0o700)
        except FileExistsError:
            pass
        else:
            parent = os.open(self.directory.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(parent)
            finally:
                os.close(parent)
        status = self.directory.stat()
        require(status.st_uid == os.geteuid() and status.st_mode & 0o077 == 0,
                "sample journal directory must be private")

    @contextmanager
    def locked(self, resources):
        from fcntl import LOCK_EX, LOCK_NB, flock

        with resources.hold(files=1) if resources is not None else nullcontext():
            try:
                fd = os.open(self.directory, os.O_RDONLY | os.O_DIRECTORY)
                try:
                    flock(fd, LOCK_EX | LOCK_NB)
                    yield fd
                finally:
                    os.close(fd)
            except OSError as error:
                raise Pending("local sample journal") from error

    def _read(self, path, limit, resources):
        with resources.hold(files=1) if resources is not None else nullcontext():
            try:
                with path.open("rb") as file:
                    size = os.fstat(file.fileno()).st_size
                    return file.read(size + 1) if size <= limit else b""
            except FileNotFoundError:
                return None

    def load(self, block, policy, rows, indices, resources):
        marker = self._read(self.directory / (block.hex() + ".seen"), len(_INTENT) + 32, resources)
        path = self.directory / (block.hex() + ".plan")
        raw = self._read(path, _RECORD_BYTES + 8 * indices, resources)
        if marker is None and raw is None:
            return None, False
        prefix = _RECORD + block + bytes((policy,)) + u64(rows)
        if (marker != _INTENT + block or raw is None or not raw.startswith(prefix)
                or len(raw) not in (_RECORD_BYTES, _RECORD_BYTES + 8 * indices)
                or sha256(memoryview(raw)[:-32]).digest() != raw[-32:]):
            return None, True
        mode = raw[len(prefix)]
        if mode == 0 and len(raw) == _RECORD_BYTES:
            return FULL_CHECK, True
        if mode == 1 and indices and len(raw) == _RECORD_BYTES + 8 * indices:
            return tuple(index for index, in iter_unpack("<Q", memoryview(raw)[len(prefix) + 1:-32])), True
        return None, True

    def _write(self, fd, path, raw, resources):
        unit = os.fstatvfs(fd).f_frsize
        if unit <= 0:
            raise Pending("local sample journal volume")
        disk = ((len(raw) + unit - 1) // unit) * unit
        debit = resources.hold(files=1, disk=disk) if resources is not None else nullcontext()
        with debit:
            temporary = self.directory / ".choice.tmp"
            flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW
            try:
                with os.fdopen(os.open(temporary, flags, 0o600), "wb") as file:
                    file.write(raw)
                    file.flush()
                    os.fsync(file.fileno())
                os.replace(temporary, path)
                os.fsync(fd)
            finally:
                temporary.unlink(missing_ok=True)

    def begin(self, fd, block, resources):
        self._write(fd, self.directory / (block.hex() + ".seen"), _INTENT + block, resources)

    def save(self, fd, block, policy, rows, plan, resources):
        prefix = _RECORD + block + bytes((policy,)) + u64(rows)
        raw = prefix + b"\0" if plan == FULL_CHECK else prefix + b"\1" + b"".join(map(u64, plan))
        self._write(fd, self.directory / (block.hex() + ".plan"), raw + sha256(raw).digest(), resources)


def check_rows(block, pairs, rows, verify, *, bond, all_items=False, settings=None, policy=0,
               auxiliary_checks=0, randbelow=None, store=None, saved_plan=None, known_plan=False,
               remember_plan=None, begin_plan=None, production_work=0, resources=None):
    """Price, persist, then replay an authenticated table's private selection.

    verify(pair_index, positions) returns the first unequal row, if any.
    A full selection and its checked prefix can stay as ranges. Policy 2 also checks both bait rows
    of every pair and samples only with a durable store keyed by the mined block.
    """
    require(len(block) == 32 and 0 <= bond <= MAX_U128, "sample context")
    total = rows * len(pairs)
    require(0 <= rows <= MAX_U64 and total <= MAX_U64 and (rows > 0 or not pairs), "sample table width")
    values = settings or defaults()
    limit = values[6, "SamplePairs"][0]
    budget = values[6, "CheckBudget"][0]
    if not all_items and (not pairs or bond == 0):
        affordable_pairs((production_work,) if pairs else (), limit, budget, auxiliary_checks)
    if not pairs:
        return (), None

    full = all_items or bond == 0
    require(policy in (0, 1, SAFETY_POLICY), "sample policy")
    safety = policy == SAFETY_POLICY
    pool_policy = 0
    if safety:
        require(all(isinstance(pair.draw, SafetyDraw) for pair in pairs), "policy 2 sample table")
        pool_policy = pairs[0].draw.pool_policy
        require(rows == pairs[0].draw.rows and all(pair.draw.pool_policy == pool_policy for pair in pairs),
                "policy 2 sample table")
    schedule = pairs[0].draw.schedule if policy == 1 else None
    bands = schedule.bands if schedule is not None else ()
    pricing_memory = 8192 + 256 * len(bands)

    def journal_lock():
        return store.locked(resources) if store is not None else nullcontext()

    with (resources.memory_buffer(pricing_memory) if resources is not None else nullcontext()) as debit:
        plan, known = saved_plan, known_plan or saved_plan is not None
        saved_full = not safety and type(plan) is str and plan == FULL_CHECK
        if store is not None and not full:
            with journal_lock():
                record, recorded = store.load(block, policy, rows, 0, resources)
            saved_full = record == FULL_CHECK
            known |= recorded
        full |= saved_full or (safety and store is None)
        if not full:
            numerator, denominator, minimum = (values[6, name][0] for name in
                                               ("SampleNumerator", "SampleDenominator", "SampleMin"))
            if policy:
                require((numerator, denominator, minimum) == (1, 32, 1), f"policy {policy} sample fraction")
            quotas = base_quotas(numerator, denominator, minimum, pool_policy)
            extra_rows = safety_quota(numerator, denominator, minimum) if safety else None
            strata = strata_for(quotas, bands, extra_rows, pool_policy)
            extra = sum(values[5, name][0] for name in ("OutcomeBuild", "OutcomeCheck")) if policy == 1 else 0
            load = values[6, "CheckLoad"][0]
            if safety:
                # Both bait rows of every pair and all auxiliary checks are reserved before the draw.
                mandatory, prices = zip(*(safety_prices(pair, load) for pair in pairs))
                count = affordable_pairs(prices, limit, budget, auxiliary_checks + sum(mandatory))
            else:
                count = affordable_pairs((sample_price(pair, quotas, bands, load, extra)
                                          for pair in pairs), limit, budget, auxiliary_checks)
            indices = count * sum(stratum[2] for stratum in strata)
            if debit is not None:
                debit.resize(pricing_memory + 224 * indices)
            with journal_lock() as fd:
                if store is not None:
                    plan, recorded = store.load(block, policy, rows, indices, resources)
                    known |= recorded
                if type(plan) is str and plan == FULL_CHECK:
                    full = saved_full = True
                elif not _valid_sample(plan, count, strata, rows, total):
                    full = known
                    if not full:
                        if store is not None:
                            store.begin(fd, block, resources)
                        if begin_plan is not None:
                            begin_plan()
                        entropy = (randbelow if randbelow is not None else
                                   private_words() if safety else secrets.randbelow)
                        try:
                            plan = draw_sample(count, len(pairs), rows, strata, entropy)
                        except (OSError, NotImplementedError):
                            full = True
                        else:
                            if store is not None:
                                store.save(fd, block, policy, rows, plan, resources)
                            if remember_plan is not None:
                                remember_plan(plan)
        if full:
            if safety:
                require(0 <= production_work <= MAX_U128 and 0 <= auxiliary_checks <= MAX_U128,
                        "full replay work bounds")
                if not production_work or production_work + auxiliary_checks > budget:
                    raise Pending("local full replay budget")
            elif saved_full and not all_items:
                affordable_pairs((), limit, budget, auxiliary_checks)
            selected = range(total)
            groups = ((pair, range(rows)) for pair in range(len(pairs)))
        else:
            selected = with_bait(plan, len(pairs), rows) if safety else plan
            groups = ((pair, tuple(index % rows for index in group))
                      for pair, group in groupby(selected, key=lambda index: index // rows))
        for pair, positions in groups:
            wrong = verify(pair, positions)
            if wrong is not None:
                index = item_index(pair, wrong, rows, len(pairs))
                checked = selected[:index + 1 if full else bisect_right(selected, index)]
                return checked, index
        if full and not saved_full and (not all_items or not known):
            if store is not None:
                with journal_lock() as fd:
                    # An explicit audit preserves the previous draw. On repair,
                    # replace the plan before restoring a missing replay marker.
                    _, recorded = store.load(block, policy, rows, 0, resources)
                    if not (all_items and recorded):
                        store.save(fd, block, policy, rows, FULL_CHECK, resources)
                        store.begin(fd, block, resources)
            if remember_plan is not None:
                remember_plan(FULL_CHECK)
        return selected, None
