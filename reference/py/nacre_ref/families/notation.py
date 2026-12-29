"""Generated notation, prompt framing, and complete ordinary spans."""

from collections.abc import Iterable, Sequence

from ..outcome import FamilyNotImplemented
from .api import CheckContext, Ids, InputSink, InvalidRules, InvalidTurn, Job, SpanDecoder
from .math import I64_MAX, I64_MIN, checked_i64


ORDINARY_IDS = 154820
SPACE_ID = 220  # Single ASCII space in the pinned 01 tokenizer.

_PROMPT_PREFIX = (154822, 154824, 154827)
_ASSISTANT_OPEN = (154828, 154841)
_GRAPHIC_OFFSET = 33
_COMMA = ord(",") - _GRAPHIC_OFFSET
_QUESTION = ord("?") - _GRAPHIC_OFFSET


def _decimal_ids(value: int) -> bytes:
    return bytes(ord(char) - _GRAPHIC_OFFSET for char in str(value))


def write_prompt(job: Job, fields: Iterable[int], sink: InputSink) -> None:
    """Frame the opcode and the supplied fields in their existing flat order."""
    family, level = job.key.family, job.key.level
    if job.key.generator != 1 or not 0 <= family < 32:
        raise FamilyNotImplemented(job.key)
    if sink.job is not job:
        raise InvalidRules("generated input sink belongs to a different job")
    if sink.written:
        raise InvalidRules("generated initial prompt requires an empty sink")
    opcode = 25 + 4 * level + family if family < 4 else 100 + 8 * (family - 4) + level
    limit = job.reservations.input_ids
    retrieval = family == 3
    suffix = (_QUESTION, *_ASSISTANT_OPEN) if retrieval else _ASSISTANT_OPEN

    data = bytearray(_decimal_ids(opcode))
    frame_size = len(_PROMPT_PREFIX) + len(suffix)
    if frame_size + len(data) > limit:
        raise InvalidRules("generated input ID bound")
    for value in fields:
        digits = _decimal_ids(checked_i64(value))
        if frame_size + len(data) + 1 + len(digits) > limit:
            raise InvalidRules("generated input ID bound")
        data.append(_COMMA)
        data.extend(digits)
    if retrieval and frame_size + len(data) != job.reservations.input_ids:
        raise InvalidRules("generated input size")
    sink.write((*_PROMPT_PREFIX, *data, *suffix))


def ticket_reply(ticket: int) -> Ids:
    """Frame one nonterminal ticket for a simulated call."""
    if type(ticket) is not int or not 10_000_000 <= ticket <= 99_999_999:
        raise InvalidRules("generated ticket range")
    return (154845, *_decimal_ids(ticket), 154846, *_ASSISTANT_OPEN)


def integer_list(job: Job | CheckContext, text: str, arity: int, low: int, high: int) -> tuple[int, ...]:
    """Scan exactly arity canonical signed fields within the inclusive range."""
    if (type(arity) is not int or arity < 1 or type(low) is not int or type(high) is not int
            or not I64_MIN <= low <= high <= I64_MAX):
        raise InvalidRules("generated integer list limits")
    size = len(text)
    if not 2 * arity - 1 <= size <= min(21 * arity - 1, job.reservations.decoded_bytes):
        raise InvalidTurn("integer list size")

    values = []
    pos = 0
    for field in range(arity):
        if pos == size:
            raise InvalidTurn("missing integer field")
        negative = text[pos] == "-"
        pos += int(negative)
        if pos == size or not "0" <= text[pos] <= "9":
            raise InvalidTurn("expected ASCII digit")
        if text[pos] == "0" and (negative or (pos + 1 < size and text[pos + 1] != ",")):
            raise InvalidTurn("noncanonical zero")

        # The next digit must fit before multiplying or adding it.
        magnitude = 0
        cutoff, last_digit = divmod(-low if negative else high, 10)
        while pos < size and "0" <= text[pos] <= "9":
            digit = ord(text[pos]) - ord("0")
            if magnitude > cutoff or (magnitude == cutoff and digit > last_digit):
                raise InvalidTurn("integer field range")
            magnitude = 10 * magnitude + digit
            pos += 1
        value = -magnitude if negative else magnitude
        if not low <= value <= high:
            raise InvalidTurn("integer field range")
        values.append(value)

        if field + 1 < arity:
            if pos == size or text[pos] != ",":
                raise InvalidTurn("expected comma")
            pos += 1
    if pos != size:
        raise InvalidTurn("extra bytes in integer list")
    return tuple(values)


def decode_span(job: Job, ids: Sequence[int], decode: SpanDecoder, remaining_bytes: int) -> str:
    """Decode an ordinary span once using the caller's remaining byte budget.

    The decoder checks its budget as it assembles token pieces. Check the
    returned text too, without making another encoded copy of the span.
    """
    limits = job.reservations
    if type(remaining_bytes) is not int or not 0 <= remaining_bytes <= limits.decoded_bytes:
        raise InvalidRules("generated span budget")
    if len(ids) > limits.output_ids:
        raise InvalidTurn("ordinary span ID bound")
    if any(type(token) is not int or not 0 <= token < ORDINARY_IDS for token in ids):
        raise InvalidTurn("nonordinary span ID")
    try:
        text = decode(ids, remaining_bytes)
    except ValueError as error:
        raise InvalidTurn("undecodable ordinary span") from error
    if type(text) is not str or len(text) > remaining_bytes:
        raise InvalidTurn("invalid ordinary span or excess decoded bytes")
    if not text.isascii():
        # One byte per code point is already accounted for by len(text).
        extra = remaining_bytes - len(text)
        for char in text:
            code = ord(char)
            if 0xD800 <= code <= 0xDFFF:
                raise InvalidTurn("invalid UTF-8 span")
            extra -= (code >= 0x80) + (code >= 0x800) + (code >= 0x10000)
            if extra < 0:
                raise InvalidTurn("excess decoded bytes")
    return text


def check_tokenizer_mapping(decode: SpanDecoder) -> None:
    """Validate the prescribed single-piece mapping with the staged decoder."""
    for code in range(32, 127):
        token = SPACE_ID if code == 32 else code - _GRAPHIC_OFFSET
        try:
            text = decode((token,), 1)
        except ValueError as error:
            raise InvalidRules("undecodable generated tokenizer mapping") from error
        if text != chr(code):
            raise InvalidRules(f"generated tokenizer mapping for ASCII {code}")
