"""Generate spec 11 §§2–4 *complete frames* using the Python reference NBE.

Run from the root with the prepared reference virtual environment. The Rust
and Bare codecs are intentionally not imported by this generator.
"""
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / 'reference/py'))
from nacre_ref.nbe import H, V1, V2, Z, blob, option, seq, string, u8, u16, u32, u64  # noqa: E402
from nacre_ref.trace_paths import FIRST_LAYOUT_SOURCE_REVISION, trace_dir  # noqa: E402

V6 = u16(6)


def frame(body):
    assert 0 < len(body) <= 8388604
    return u32(len(body)) + body


def app(direction, tag, request, fields=b''):
    return V1 + u8(direction) + u8(tag) + u64(request) + fields


peer = bytes([7]) * 32
channel = 'nacre/3/0/txs'
header_channel = 'nacre/4294967295/4294967295/headers'
net = u32(4) + u32(0)
route = net + Z
blocks = string('nacre/4/0/blocks', 128)
empty_body = V6 + bytes(5)
body_id = H('block-body', empty_body)
inv = V1 + net + u8(6) + body_id + u64(len(empty_body))
get = V1 + u64(13) + u8(6) + body_id + u64(0) + u32(len(empty_body))
data = get + u64(len(empty_body)) + option(blob(empty_body))
gossip = V1 + inv + option(blob(empty_body))
points = [u64(i) + u8(i)*32 for i in range(5)]
locator = V2 + u64(9)
hello = V1 + u8(0) + u16(7) + route + option(None) + seq(map(u8, (5, 6, 58, 59, 70, 73)))
locate = V1 + u8(1) + locator + seq(points[2::-1]) + u16(2)
page = V1 + u8(2) + locator + option(points[2]) + seq(points[3:]) + u8(1)
feed = V1 + u8(6) + V1 + inv + peer + u64(3) + u64(1)
query = V1 + u64(21) + u8(70) + peer + Z + u64(24703)
dispute = V1 + net + u8(70) + peer + u64(592)
records = [
    ('start', 'start', V2 + bytes(range(32))),
    ('ready-true', 'ready', V2 + u8(1)),
    ('ready-false', 'ready', V2 + u8(0)),
    ('join', 'core', app(0, 0, 0x0102030405060708, string(channel, 128))),
    ('leave', 'core', app(0, 1, 0xffffffffffffffff, string(header_channel, 128))),
    ('publish', 'core', app(0, 2, 3, blocks + gossip)),
    ('fetch', 'core', app(0, 3, 13, route + get + seq([peer], 16))),
    ('serve', 'core', app(0, 4, 25, route + peer + data)),
    ('fetch-result', 'sidecar', app(1, 1, 13, route + peer + data)),
    ('serve-request', 'sidecar', app(1, 2, 25, route + peer + get)),
    ('send-hello', 'core', app(0, 9, 11, route + peer + hello)),
    ('send-locate', 'core', app(0, 9, 12, route + peer + locate)),
    ('receive-page', 'sidecar', app(1, 6, 0, route + peer + page)),
    ('send-inv', 'core', app(0, 9, 14, route + peer + V1 + u8(3) + inv)),
    ('send-feed', 'core', app(0, 9, 15, route + peer + feed)),
    ('send-find', 'core', app(0, 9, 16, route + peer + V1 + u8(7) + query)),
    ('receive-found', 'sidecar', app(1, 6, 0, route + peer + V1 + u8(8) + query + option(dispute))),
    ('deliver', 'sidecar', app(1, 0, 0, blocks + peer + gossip)),
    ('set-relay-direct', 'core', app(0, 5, 5, u8(0) + seq([], 128))),
    ('set-relay-client', 'core', app(0, 5, 6, u8(1) + seq([peer], 128))),
    ('set-relay-serve', 'core', app(0, 5, 7, u8(2) + seq([peer], 128))),
    ('add-peer', 'core', app(0, 6, 8, peer)),
    ('stats', 'core', app(0, 7, 9)),
    ('shutdown', 'core', app(0, 8, 10)),
    ('peer-up', 'sidecar', app(1, 3, 0, peer + u8(1) + u8(0))),
    ('peer-down-relay', 'sidecar', app(1, 3, 0, peer + u8(0) + u8(1))),
    ('stats-reply', 'sidecar', app(1, 4, 9, u16(4) + u16(3) + u16(2) + u32(0x04030201)
                                  + u64(0xfedcba9876543210) + u64(0xffffffffffffffff))),
    ('log', 'sidecar', app(1, 5, 0, u8(1) + string('état', 4096))),
    ('ack-queued', 'sidecar', app(1, 7, 5, u8(0))),
    ('ack-refused', 'sidecar', app(1, 7, 8, u8(1))),
    ('ack-unavailable', 'sidecar', app(1, 7, 6, u8(2))),
]

output = [{'name': name, 'kind': kind, 'frame': frame(body).hex()} for name, kind, body in records]
Path(__file__).with_name('ipc-frames.json').write_text(json.dumps(output, indent=2) + '\n')

# Independent boundary checks for the sidecar's public derive-key digest.
lengths = (0, 1, 63, 64, 65, 1023, 1024, 1025, 2048, 3073, 4096, 5177, 1048576, 4194304)
hashes = {n: H('block-body', bytes([0xa5])*n).hex() for n in lengths}
Path(__file__).with_name('hashes.json').write_text(json.dumps(hashes, indent=2) + '\n')

# Wire prefixes for public routing and staging selectors. Hashes, model layout,
# source material and other owner-level predicates are intentionally opaque.
def buckets(start, stop):
    return seq(u8(i) + u32(1) + seq([Z]) for i in range(start, stop))


# Historical catalog rejected by the live Rust and sidecar codecs.
genesis_trace = json.loads((trace_dir(FIRST_LAYOUT_SOURCE_REVISION) / '00-genesis.json').read_text())
old_formats = next(bytes.fromhex(obj['nbe']) for obj in genesis_trace['objects'] if obj['type'] == 'Formats')
# A v6 header includes genesis, a body ID and the package commitment.
# Its work and state are placeholders, never claims of validity.
header = (V6 + route + u64(1) + Z + u64(0) + u64(1) + Z * 7
          + u32(0) + Z * 3 + u64(0) + Z + u64(0) * 3 + body_id + u64(len(empty_body)) + Z
          + bytes(16) + option(None) + bytes(16))
release = V1 + net + H('block-header', header) + u64(1) + Z
source = V1 + u32(4) + u32(2) + Z + u64(0) + Z
state = V2 + Z + bytes(48) + u8(0) + bytes(16) + Z
snapshot = V2 + net + u64(1) + Z + state + Z * 3 + u64(1)
assert len(header) == 591 and len(release) == 82 and len(snapshot) == 285
selectors = [
    (5, 'block-header', header, [0, 2, 6]),
    (18, 'release', release, [0, 2, 6]),
    (19, 'patch', V1 + source + release + V1 + u8(0) + u8(0), [2, 4, 84, 86, 90, 166, 168, 169]),
    (50, 'snapshot-index', snapshot, [0, 2, 6, 50]),
    (52, 'export-index', V1 + release + u8(0) + string('1', 128) + blob(b''), [2, 4, 8, 84, 85, 86, 87]),
    (17, 'manifest', V1 + u8(1) + u8(0), [2, 3]),
    (27, 'exam-problem', V2 + Z + seq([Z]) + u8(0) + Z, [34, 67]),
    (28, 'exam-shard', V2 + u8(24) + seq([Z + Z]), [2]),
    (29, 'exam-suites', V2 + buckets(7, 25), [2, 3, 8, 3 + 17 * 38]),
    (30, 'exam-pool', V2 + u8(0) + u16(0) + buckets(0, 7) + Z, [2, 3, 5, 6, 11]),
    (34, 'tokenizer', V1 + u8(0) + (u64(1) + Z) * 3, [2]),
    (36, 'scorer', V1 + Z + Z + u16(1) + u16(1), [66, 68]),
    (40, 'proposal', V1 + u8(2) + string('x', 120) + Z * 3 + option(Z) + seq([Z])
     + u8(1) + u64(1) + u64(2) + u32(1), [2]),
    (41, 'rules', V1 + Z * 9 + option(None), [290]),
    (42, 'formats', old_formats, [2, 3, 39, 179, 354, 563, 564]),
    (45, 'migration', V1 + Z * 5 + u64(1) * 2 + u8(0), [178]),
]
vectors = [dict(kind=k, data=data.hex(), id=H(tag, data).hex(), offsets=offsets)
           for k, tag, data, offsets in selectors]
Path(__file__).with_name('selectors.json').write_text(json.dumps(vectors, indent=2) + '\n')
