"""Flat objects and ID-delimited simulated calls."""

from collections.abc import Mapping
import re

from ..guards import INTEGER, NAME, TEXT
from ..outcome import FamilyNotImplemented
from .api import Answer, Call, CheckContext, InvalidRules, InvalidTurn, Job
from .notation import ORDINARY_IDS, integer_list


Value = str | int | bool

_FIELD_LIMIT = 16
_I32_MIN = -(1 << 31)
_I32_MAX = (1 << 31) - 1
_SPACE = re.compile(r"[ \t\r\n]*")
_KEY = re.compile(f'"({NAME.pattern})"')
_STRING = re.compile(f'"({TEXT.pattern})"')
_BOOLEAN = re.compile(r"true|false")
_VALUE_PATTERNS = {str: _STRING, int: INTEGER, bool: _BOOLEAN}


def read_object(job: Job | CheckContext, answer: Answer, fields: Mapping[str, type]) -> dict[str, Value]:
    """Read one complete flat object with the supplied exact field types."""
    if job.key.generator != 1 or job.key.family != 3:
        raise FamilyNotImplemented(job.key)
    if len(fields) > _FIELD_LIMIT or any(
        type(key) is not str or not NAME.fullmatch(key) or kind not in (str, int, bool)
        for key, kind in fields.items()
    ):
        raise InvalidRules("invalid object schema")

    text = answer.text
    # Every byte in a valid object is ASCII, so no encoded copy is needed.
    if len(text) > job.reservations.decoded_bytes or not text.isascii():
        raise InvalidTurn("object byte bound or alphabet")
    pos = _SPACE.match(text).end()

    def punctuation(symbol: str) -> None:
        nonlocal pos
        if not text.startswith(symbol, pos):
            raise InvalidTurn(f"expected object delimiter {symbol}")
        pos = _SPACE.match(text, pos + 1).end()

    result: dict[str, Value] = {}
    punctuation("{")
    if not text.startswith("}", pos):
        while True:
            key_match = _KEY.match(text, pos)
            if key_match is None:
                raise InvalidTurn("expected quoted object key")
            key = key_match[1]
            if key not in fields or key in result:
                raise InvalidTurn("unexpected or duplicate object field")
            pos = _SPACE.match(text, key_match.end()).end()
            punctuation(":")

            kind = fields[key]
            match = _VALUE_PATTERNS[kind].match(text, pos)
            if match is None:
                raise InvalidTurn("object field type or spelling")
            if kind is str:
                result[key] = match[1]
            elif kind is int:
                result[key], = integer_list(job, match[0], 1, _I32_MIN, _I32_MAX)
            else:
                result[key] = match[0] == "true"
            pos = _SPACE.match(text, match.end()).end()
            if not text.startswith(",", pos):
                break
            punctuation(",")

    punctuation("}")
    if pos != len(text) or len(result) != len(fields):
        raise InvalidTurn("trailing object text or missing fields")
    return dict(sorted(result.items()))


def read_call(job: Job | CheckContext, call: Call) -> tuple[str, dict[str, str]]:
    """Read one ID-delimited call with canonical i32 spelling for x."""
    if job.key.generator != 1 or job.key.family != 2:
        raise FamilyNotImplemented(job.key)
    ids = call.ids
    size = len(ids)
    # The body always needs a thinking close and an observation stop.
    if size + 2 > job.reservations.output_ids:
        raise InvalidTurn("call ID bound")
    pos = 0

    def delimiter(marker: int) -> None:
        nonlocal pos
        if pos == size or type(ids[pos]) is not int or ids[pos] != marker:
            raise InvalidTurn("unexpected call delimiter")
        pos += 1

    def span(*ends: int) -> str:
        nonlocal pos
        start = pos
        while pos < size:
            token = ids[pos]
            if type(token) is not int or token < 0:
                raise InvalidTurn("invalid call ID")
            if token >= ORDINARY_IDS:
                break
            pos += 1
        if pos == size or ids[pos] not in ends:
            raise InvalidTurn("unterminated call span or embedded delimiter")
        # History supplies complete spans already charged to the job budget.
        try:
            text = call.decode(ids[start:pos]) if start < pos else ""
        except ValueError as error:
            raise InvalidTurn("undecodable call span") from error
        if type(text) is not str:
            raise InvalidTurn("invalid decoded call span")
        return text

    delimiter(154843)
    name = span(154847, 154844)
    if not NAME.fullmatch(name):
        raise InvalidTurn("invalid call name")
    args: dict[str, str] = {}
    while pos < size and ids[pos] == 154847:
        delimiter(154847)
        key = span(154848)
        if not NAME.fullmatch(key) or key in args or len(args) == _FIELD_LIMIT:
            raise InvalidTurn("invalid, duplicate or excess call key")
        delimiter(154848)
        delimiter(154849)
        value = span(154850)
        if key == "x":
            integer_list(job, value, 1, _I32_MIN, _I32_MAX)
        elif not TEXT.fullmatch(value):
            raise InvalidTurn("invalid call value alphabet or length")
        args[key] = value
        delimiter(154850)
    delimiter(154844)
    if pos != size:
        raise InvalidTurn("trailing call IDs")
    return name, dict(sorted(args.items()))
