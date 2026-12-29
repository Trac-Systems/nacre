"""08:764–835,899–924. Authenticate a collection package and its named row."""

from contextlib import ExitStack, closing, contextmanager
from sys import getsizeof

from .catalog import QUOTAS
from .consensus import Pending
from .nbe import HashSink, list_branch, require, u16
from .node_stream import PART_BYTES, STREAM_MEMORY, package_root
from .verification import item_result_id


STORED_KINDS = tuple(kind for kind, quota in enumerate(QUOTAS) for _ in range(quota))


def _chunks(payload):
    return (payload,) if isinstance(payload, bytes) else payload


@contextmanager
def _payload(store, owner, length, limit, resources, *, body_matches):
    try:
        supplied = store.get(owner)
    except (MemoryError, OSError) as error:
        raise Pending("local payload input") from error
    if supplied is None:
        raise Pending("missing-data")
    if not isinstance(supplied, (bytes, tuple, list)):
        raise Pending("payload parts")
    if len(supplied) > limit:
        raise Pending("local payload bytes")
    with resources.memory_buffer(STREAM_MEMORY + getsizeof(supplied)) as memory:
        if isinstance(supplied, bytes):
            payload, size = supplied, len(supplied)
        else:
            if isinstance(supplied, list):
                memory.add(getsizeof(()) + 8 * len(supplied))
            payload = tuple(supplied)
            size = 0
            for part in payload:
                if not isinstance(part, bytes) or not 0 < len(part) <= PART_BYTES:
                    raise Pending("payload parts")
                size += len(part)
                if size > limit:
                    raise Pending("local payload bytes")
                memory.add(getsizeof(part))
        if size != length:
            digest = HashSink("edit-payload", size)
            for part in _chunks(payload):
                digest.write(part)
            if body_matches and digest.digest() == owner:
                raise ValueError("opening length")
            raise Pending("payload length")
        yield payload


@contextmanager
def authenticate_package(ranges, header, store, through, resources, *, body_matches):
    """Hash the logical package once and retain only the detached prefix for replay."""
    with ExitStack() as retained:
        page = min(resources.chunk_bytes, header.package_bytes)
        retained.enter_context(resources.hold(memory=STREAM_MEMORY + 4 * page))
        prefix = {}
        payloads_match = True

        def chunks():
            nonlocal payloads_match
            yield from ranges.body.chunks()
            for comparison, (owner, length) in enumerate(ranges.occurrences(), 1):
                if owner in prefix:
                    payload, actual, digest = prefix[owner]
                    if actual != length:
                        if body_matches and digest == owner:
                            raise ValueError("opening length")
                        raise Pending("payload length")
                    yield from _chunks(payload)
                    continue
                with ExitStack() as copy:
                    payload = copy.enter_context(_payload(store, owner, length, ranges.limits.payload_bytes,
                                                          resources, body_matches=body_matches))
                    digest = HashSink("edit-payload", length)
                    for part in _chunks(payload):
                        digest.write(part)
                        yield part
                    digest = digest.digest()
                    payloads_match &= digest == owner
                    if comparison <= through:
                        copy.enter_context(resources.hold(memory=1024))
                        prefix[owner] = payload, length, digest
                        retained.callback(copy.pop_all().close)

        with closing(chunks()) as stream:
            _, digest = package_root(stream, header.package_bytes)
        if not (body_matches and payloads_match) and digest != header.part_root:
            raise Pending("missing-data")
        require(body_matches, "filing body ID")
        require(payloads_match, "filing payload ID")
        require(digest == header.part_root, "filing part root")
        yield {owner: payload for owner, (payload, _, _) in prefix.items()}


def bind_claimed_row(ranges, header, action, index, endpoints, draw):
    """Bind every row, keeping only the named row and its exact path."""
    rows = ranges.schedule.rows
    claimed = None

    def ids(wires):
        nonlocal claimed
        prefix = b""
        for offset, row in enumerate(wires):
            comparison, position = divmod(offset, rows)
            if position == 0:
                prefix = u16(3) + draw + endpoints[comparison] + endpoints[comparison + 1]
            digest = item_result_id(prefix, row)
            if offset == index:
                require(digest == action.result, "filing result ID")
                claimed = row
            yield digest

    with (ranges.rows.reserve_reader(),
          closing(ranges.row_views(stored_kinds=STORED_KINDS)) as wires):
        digest, path = list_branch(ids(wires), index, header.item_count)
    require(digest == header.item_root, "filing item root")
    require(path == action.path, "filing list proof")
    return claimed
