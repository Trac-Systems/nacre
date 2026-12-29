"""Private, explicitly trusted test checkpoints separate from the coinless replay."""
from dataclasses import replace
from functools import cache
from hashlib import sha256
from unittest.mock import patch

from reference.py.nacre_ref.consensus import Body
from reference.py.nacre_ref.ledger import Account
from reference.py.nacre_ref.nbe import H
from reference.py.nacre_ref.network import Network, state
from reference.py.nacre_ref.replay import replay


def fixture_work(key, header):
    """Deterministic test-only engine for fixtures unrelated to RandomX."""
    return sha256(b"nacre-test-work" + key + header).digest()


def fake_work():
    return patch("reference.py.nacre_ref.consensus._randomx_work_hash", new=fixture_work)


@cache
def network():
    return Network()


@fake_work()
def advance(p, last):
    net = network()
    while p.height < last:
        p = replay(net, p, Body().encode(), producer=net.keys["producer"]).child
    return p


@fake_work()
def funded(*, amount=100000000, height=1, initial=False):
    """Supply at an assumed checkpoint is external test input. Never touch Genesis."""
    net = network()
    p = advance(net.parent, height)
    book = p.book.copy()
    book.accounts = {k.account: Account(amount, None if initial else k.rule) for k in net.keys.values()}
    raw = state(None, net.upgrade, p.minimum, book.leaves, book.total)
    header = replace(p.header, state=H("state", raw)).mine(ids=p.ids[:-1])
    return replace(p, book=book, header=header, state=raw, ids=p.ids[:-1]+(header.id,))
