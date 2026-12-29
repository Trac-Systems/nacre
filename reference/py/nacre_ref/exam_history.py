"""Branch-local indexes over shared exam history."""

from collections.abc import Mapping, Set
from dataclasses import dataclass
from types import MappingProxyType


@dataclass(frozen=True, slots=True)
class _Node:
    key: object
    value: object
    left: "_Node | None"
    right: "_Node | None"
    height: int


def _height(node):
    return node.height if node else 0


def _node(key, value, left, right):
    return _Node(key, value, left, right, 1 + max(_height(left), _height(right)))


def _rotate_left(node):
    pivot = node.right
    left = _node(node.key, node.value, node.left, pivot.left)
    return _node(pivot.key, pivot.value, left, pivot.right)


def _rotate_right(node):
    pivot = node.left
    right = _node(node.key, node.value, pivot.right, node.right)
    return _node(pivot.key, pivot.value, pivot.left, right)


def _put(node, key, value):
    if node is None:
        return _node(key, value, None, None)
    if key == node.key:
        return _node(key, value, node.left, node.right)
    left, right = node.left, node.right
    if key < node.key:
        left = _put(left, key, value)
    else:
        right = _put(right, key, value)
    if _height(left) > 1 + _height(right):
        if _height(left.right) > _height(left.left):
            left = _rotate_left(left)
        return _rotate_right(_node(node.key, node.value, left, right))
    if _height(right) > 1 + _height(left):
        if _height(right.left) > _height(right.right):
            right = _rotate_right(right)
        return _rotate_left(_node(node.key, node.value, left, right))
    return _node(node.key, node.value, left, right)


def _keys(node):
    if node:
        yield from _keys(node.left)
        yield node.key
        yield from _keys(node.right)


class HistoryMap(Mapping):
    """Retain immutable paths so a branch can discard its own deltas by dropping its root."""

    def __init__(self, base=MappingProxyType({}), *, root=None, extra=0):
        self._base, self._root, self._extra = base, root, extra

    def copy(self):
        return type(self)(self._base, root=self._root, extra=self._extra)

    def __getitem__(self, key):
        node = self._root
        while node:
            if key == node.key:
                return node.value
            node = node.left if key < node.key else node.right
        return self._base[key]

    def __setitem__(self, key, value):
        extra = self._extra + (key not in self)
        self._root = _put(self._root, key, value)
        self._extra = extra

    def __iter__(self):
        yield from self._base
        yield from (key for key in _keys(self._root) if key not in self._base)

    def __len__(self):
        return len(self._base) + self._extra

    def setdefault(self, key, value):
        if key not in self:
            self[key] = value
        return self[key]


class HistorySet(Set):
    def __init__(self, base=frozenset(), changes=None):
        self._base = base
        self._changes = HistoryMap() if changes is None else changes

    def copy(self):
        return HistorySet(self._base, self._changes.copy())

    def __contains__(self, key):
        return key in self._base or key in self._changes

    def __iter__(self):
        yield from self._base
        yield from self._changes

    def __len__(self):
        return len(self._base) + len(self._changes)

    @classmethod
    def _from_iterable(cls, items):
        return set(items)

    def add(self, key):
        if key not in self:
            self._changes[key] = None

    def update(self, keys):
        for key in keys:
            self.add(key)

    def isdisjoint(self, other):
        return all(key not in self for key in other)
