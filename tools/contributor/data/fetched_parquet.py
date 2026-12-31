"""Preflight the projected Parquet columns before handing them to Arrow."""

import binascii
import hashlib
import io
from itertools import repeat
import os
import struct

from fetched_v2 import FetchedError, blank, check_size, frame_string, malformed


PLAIN = 0
RLE = 3
DICTIONARY = {2, 8}
STRING = 6
INTEGERS = {1: (4, "int32"), 2: (8, "int64")}


class Compact:
    """The compact protocol used for Parquet metadata and page headers."""

    def __init__(self, read, remaining, memory):
        self.read, self.remaining, self.memory = read, remaining, memory

    def bytes(self, count):
        if not 0 <= count <= self.remaining:
            malformed()
        self.remaining -= count
        return self.read(count)

    def byte(self):
        return self.bytes(1)[0]

    def unsigned(self, bits=64):
        result = 0
        for offset in range(0, bits, 7):
            byte = self.byte()
            result |= (byte & 127) << offset
            if byte < 128:
                if result >= (1 << bits):
                    malformed()
                return result
        malformed()

    def signed(self, bits=64):
        value = self.unsigned(bits)
        return (value >> 1) ^ -(value & 1)

    def value(self, kind):
        if kind == 3:
            return self.byte()
        if kind in (4, 5, 6):
            return self.signed({4: 16, 5: 32, 6: 64}[kind])
        if kind == 7:
            return self.bytes(8)
        if kind == 8:
            count = self.unsigned(32)
            self.memory(count)
            return self.bytes(count)
        if kind in (9, 10):
            header = self.byte()
            count, element = header >> 4, header & 15
            if count == 15:
                count = self.unsigned(32)
            if count > self.remaining:
                malformed()
            self.memory(count * 16)
            return [self.element(element) for _ in range(count)]
        if kind == 11:
            count = self.unsigned(32)
            if not count:
                return []
            if count > self.remaining // 2:
                malformed()
            self.memory(count * 32)
            kinds = self.byte()
            return [(self.element(kinds >> 4), self.element(kinds & 15))
                    for _ in range(count)]
        if kind == 12:
            return self.fields()
        malformed()

    def element(self, kind):
        if kind in (1, 2):
            marker = self.byte()
            if marker not in (1, 2):
                malformed()
            return marker == 1
        return self.value(kind)

    def fields(self, spans=None):
        # The checked schema and headers use shallow structs. The parser
        # validates ignored metadata too and fails on stack exhaustion.
        fields = {}
        last = 0
        while header := self.byte():
            kind, delta = header & 15, header >> 4
            field = last + delta if delta else self.signed(16)
            if not 0 < field <= 32767 or field in fields:
                malformed()
            before = self.remaining
            fields[field] = (kind == 1) if kind in (1, 2) else self.value(kind)
            if spans is not None:
                spans[field] = (kind, before, self.remaining)
            last = field
        return fields


def integer(row, field, minimum=0):
    value = row.get(field)
    if type(value) is not int or value < minimum:
        malformed()
    return value


def dictionary(value):
    if not isinstance(value, dict):
        malformed()
    return value


def sequence(value):
    if not isinstance(value, list):
        malformed()
    return value


def name(value):
    if not isinstance(value, bytes) or not value:
        malformed()
    text = value.decode("utf-8")
    if "\0" in text:
        malformed()
    return text


def schema_paths(schema):
    definitions = iter(schema)

    def children(parent, count):
        siblings = set()
        for _ in range(count):
            field = dictionary(next(definitions, None))
            field_name = name(field.get(4))
            if field_name in siblings:
                malformed()
            siblings.add(field_name)
            path = (*parent, field_name)
            repetition = integer(field, 3)
            if repetition > 2:
                malformed()
            if 1 in field:
                if integer(field, 1) > 7 or field.get(5, 0) != 0:
                    malformed()
                yield path, field
            else:
                yield from children(path, integer(field, 5, 1))

    root = dictionary(next(definitions, None))
    if 1 in root or root.get(3, 0) != 0:
        malformed()
    name(root.get(4))
    leaves = dict(children((), integer(root, 5, 1)))
    if next(definitions, None) is not None:
        malformed()
    return leaves


def projection(schema, column):
    logical = dictionary(schema.get(10, {}))
    legacy = schema.get(6)
    if schema[3] not in (0, 1) or set(schema) & {2, 7, 8}:
        malformed()
    physical = schema[1]
    if physical == STRING:
        if logical not in ({}, {1: {}}) or legacy not in (None, 0) or not (logical or legacy == 0):
            malformed()
        return "string"
    if column != "id" or physical not in INTEGERS:
        malformed()
    width, spelling = INTEGERS[physical]
    annotation = logical.get(10)
    if (logical and (set(logical) != {10} or not isinstance(annotation, dict)
                     or set(annotation) != {1, 2} or type(annotation[1]) is not int
                     or annotation[1] != width * 8 or annotation[2] is not True)
            or legacy not in (None, 17 if width == 4 else 18)):
        malformed()
    return spelling


class ParquetInput(io.RawIOBase):
    """Keep Arrow on the same inspected descriptor and meter its reads."""

    def __init__(self, stored):
        self.stored = stored
        self.length = stored.row["bytes"]
        self.position = 0
        self.footer_offset = self.length
        self.footer = b""

    def readable(self):
        return True

    def seekable(self):
        return True

    def tell(self):
        return self.position

    def seek(self, offset, whence=os.SEEK_SET):
        self.stored.meter.check()
        if whence == os.SEEK_CUR:
            offset += self.tell()
        elif whence == os.SEEK_END:
            offset += self.length
        elif whence != os.SEEK_SET:
            malformed()
        if not 0 <= offset <= self.length:
            malformed()
        self.position = offset
        self.stored.handle.seek(min(offset, self.footer_offset))
        return offset

    def read(self, length=-1):
        if length is None or length < 0:
            raise FetchedError("unavailable")
        left = self.length - self.tell()
        length = min(length, left)
        self.stored.meter.reserve(length)
        self.stored.meter.check()
        from_file = min(length, max(self.footer_offset - self.position, 0))
        value = self.stored.handle.read(from_file)
        if from_file < length:
            start = max(self.position - self.footer_offset, 0)
            value += self.footer[start:start + length - from_file]
        if len(value) != length:
            malformed()
        self.position += length
        return value

    def project_footer(self, offset, extent, spans):
        # Arrow otherwise interprets application metadata such as an embedded
        # Arrow schema. Only the four checked structural fields are needed.
        footer = bytearray()
        for field, expected_kind in enumerate((5, 9, 6, 9), start=1):
            kind, before, after = spans.get(field, (None, 0, 0))
            if kind != expected_kind:
                malformed()
            self.seek(offset + extent - before)
            footer.append(16 | kind)
            footer.extend(self.exact(before - after))
        footer.append(0)
        self.footer_offset = offset
        self.footer = bytes(footer) + len(footer).to_bytes(4, "little") + b"PAR1"
        self.length = offset + len(self.footer)

    def exact(self, count):
        value = self.read(count)
        if len(value) != count:
            malformed()
        return value

    def readinto(self, buffer):
        data = self.read(len(buffer))
        buffer[:len(data)] = data
        return len(data)


def chunk_extent(row, footer, extents):
    if any(field in row for field in (1, 8, 9)):
        malformed()
    offset = integer(row, 2)
    if offset and not 4 <= offset < footer:
        malformed()
    meta = dictionary(row.get(3))
    length = integer(meta, 7)
    if not length:
        if integer(meta, 5) != 0 or integer(meta, 6) != 0 or 11 in meta:
            malformed()
        data = integer(meta, 9)
        if data and not 4 <= data < footer:
            malformed()
        return data, data, data, meta
    data = integer(meta, 9, 4)
    start = integer(meta, 11, 4) if 11 in meta else data
    if not start <= data < start + length <= footer:
        malformed()
    extents.append((start, start + length))
    for fields, first, second in ((row, 4, 5), (row, 6, 7), (meta, 14, 15)):
        if first not in fields and second not in fields:
            continue
        begin = integer(fields, first, 4)
        if second in fields:
            end = begin + integer(fields, second, 1)
            if end > footer:
                malformed()
            extents.append((begin, end))
        elif begin >= footer or fields is row:
            malformed()
    return start, data, start + length, meta


def footer_contents(source):
    if source.length < 12:
        malformed()
    source.seek(0)
    if source.exact(4) != b"PAR1":
        malformed()
    source.seek(-8, os.SEEK_END)
    raw = source.exact(8)
    offset = source.length - 8 - int.from_bytes(raw[:4], "little")
    if raw[4:] != b"PAR1" or not 4 <= offset < source.length - 8:
        malformed()
    source.seek(offset)
    extent = source.length - 8 - offset
    source.stored.meter.reserve(extent * 16)
    decoder = Compact(source.exact, extent, source.stored.meter.reserve)
    spans = {}
    metadata = decoder.fields(spans=spans)
    if decoder.remaining or 8 in metadata or 9 in metadata:
        malformed()
    if integer(metadata, 1, 1) not in (1, 2):
        malformed()
    schema = schema_paths(sequence(metadata.get(2)))
    groups, extents = [], []
    for group in sequence(metadata.get(4)):
        rows, columns = integer(group, 3), {}
        for chunk in sequence(group.get(1)):
            start, data, end, meta = chunk_extent(dictionary(chunk), offset, extents)
            path = tuple(name(part) for part in sequence(meta.get(3)))
            if path not in schema or path in columns or meta.get(1) != schema[path].get(1):
                malformed()
            columns[path] = (start, data, end, meta)
        if set(columns) != set(schema):
            malformed()
        groups.append((rows, columns))
    extents.sort()
    if (sum(rows for rows, _ in groups) != integer(metadata, 3)
            or any(end > start for (_, end), (start, _) in zip(extents, extents[1:]))):
        malformed()
    source.project_footer(offset, extent, spans)
    return schema, groups, extent


def read_unsigned(data, start, bits=64):
    value = 0
    for bit in range(0, bits, 7):
        if start >= len(data):
            malformed()
        byte = data[start]
        start += 1
        value |= (byte & 127) << bit
        if byte < 128:
            if value >= 1 << bits:
                malformed()
            return value, start
    malformed()


def snappy(data, size, check):
    length, cursor = read_unsigned(data, 0, 32)
    if length != size:
        malformed()
    output = bytearray()
    checked = 0
    while cursor < len(data):
        if len(output) - checked >= 65536:
            check()
            checked = len(output)
        tag = data[cursor]
        cursor += 1
        kind = tag & 3
        if kind == 0:
            length = tag >> 2
            if length >= 60:
                width = length - 59
                if cursor + width > len(data):
                    malformed()
                length = int.from_bytes(data[cursor:cursor + width], "little")
                cursor += width
            length += 1
            if cursor + length > len(data) or len(output) + length > size:
                malformed()
            output.extend(data[cursor:cursor + length])
            cursor += length
        else:
            width = (1, 2, 4)[kind - 1]
            if cursor + width > len(data):
                malformed()
            offset = int.from_bytes(data[cursor:cursor + width], "little")
            cursor += width
            if kind == 1:
                offset |= (tag & 224) << 3
                length = 4 + ((tag >> 2) & 7)
            else:
                length = 1 + (tag >> 2)
            if offset == 0 or offset > len(output) or len(output) + length > size:
                malformed()
            start = len(output) - offset
            part = output[start:start + min(length, offset)]
            output.extend((part * ((length + offset - 1) // offset))[:length])
    if len(output) != size:
        malformed()
    return output


def hybrid(data, width, count, check):
    if not 0 <= width <= 32:
        malformed()
    cursor = 0
    while count:
        check()
        header, cursor = read_unsigned(data, cursor)
        if header < 2:
            malformed()
        if header & 1:
            groups = header >> 1
            length = groups * width
            if length > len(data) - cursor or groups * 8 > count + 7:
                malformed()
            for group in range(groups):
                if group and group % 512 == 0:
                    check()
                amount = min(8, count)
                end = cursor + width
                packed = int.from_bytes(data[cursor:end], "little")
                for _ in range(amount):
                    yield packed & ((1 << width) - 1)
                    packed >>= width
                count -= amount
                cursor = end
        else:
            amount, length = header >> 1, (width + 7) // 8
            if amount > count or cursor + length > len(data):
                malformed()
            value = int.from_bytes(data[cursor:cursor + length], "little")
            if value >= 1 << width:
                malformed()
            for start in range(0, amount, 4096):
                if start:
                    check()
                yield from repeat(value, min(4096, amount - start))
            count -= amount
            cursor += length
    if cursor != len(data):
        malformed()


def plain(data, physical, count, meter):
    cursor = 0
    for row in range(count):
        if row % 4096 == 0:
            meter.check()
        if physical == STRING:
            if cursor + 4 > len(data):
                malformed()
            length = int.from_bytes(data[cursor:cursor + 4], "little")
            cursor += 4
        else:
            length, _ = INTEGERS[physical]
        if cursor + length > len(data):
            malformed()
        check_size(length, meter.shared.record_bytes)
        raw = data[cursor:cursor + length]
        cursor += length
        value = (raw.decode("utf-8") if physical == STRING
                 else str(int.from_bytes(raw, "little", signed=True)))
        check_size(len(value.encode("utf-8")), meter.shared.record_bytes)
        yield value
    if cursor != len(data):
        malformed()


def nullable(value):
    return b"\0" if value is None else b"\1" + frame_string(value)


def page_values(body, info, kind, optional, physical, dictionary_values, expected, meter):
    count = integer(info, 1)
    if count > expected:
        malformed()
    if kind == 3:
        if integer(info, 3) != count or integer(info, 6) != 0:
            malformed()
        length = integer(info, 5)
        encoding = integer(info, 4)
        declared_nulls = integer(info, 2)
        start = 0
    else:
        encoding = integer(info, 2)
        declared_nulls = None
        start = 4 if optional else 0
        if optional and (len(body) < 4 or info.get(3) != RLE):
            malformed()
        length = int.from_bytes(body[:start], "little")
    if start + length > len(body) or not optional and length:
        malformed()
    definitions = body[start:start + length]
    values = body[start + length:]
    nonnull = sum(hybrid(definitions, 1, count, meter.check)) if optional else count
    if declared_nulls is not None and count - nonnull != declared_nulls:
        malformed()
    if encoding == PLAIN:
        decoded = plain(values, physical, nonnull, meter)
    elif encoding in DICTIONARY and dictionary_values is not None and (values or not nonnull):
        def expanded():
            for index in hybrid(values[1:], values[0] if values else 0, nonnull, meter.check):
                if index >= len(dictionary_values):
                    malformed()
                yield dictionary_values[index]

        decoded = expanded()
    else:
        malformed()
    for present in hybrid(definitions, 1, count, meter.check) if optional else range(count):
        yield next(decoded) if present or not optional else None
    if next(decoded, None) is not None:
        malformed()


def projected_chunk(source, extents, schema, rows, meter):
    start, data_start, end, meta = extents
    codec = integer(meta, 4)
    if codec not in (0, 1) or integer(meta, 5) != rows:
        malformed()
    if not rows and start == end:
        return hashlib.sha256().digest(), 0, 0, 0
    physical, optional = schema[1], schema[3] == 1
    source.seek(start)
    stored_rows = page_bytes = raw_bytes = decoded_bytes = max_value = 0
    encoded_values = hashlib.sha256()
    dictionary_values = None
    dictionary_memory = 0
    data_found = False
    while source.tell() < end:
        meter.check()
        position = source.tell()
        header = Compact(source.exact, end - position, meter.reserve).fields()
        kind, expanded, compressed = (integer(header, field) for field in (1, 2, 3))
        if compressed > end - source.tell() or kind not in (0, 2, 3):
            malformed()
        check_size(expanded, meter.shared.ratio * compressed)
        meter.charge(expanded)
        meter.reserve(6 * expanded + 2 * compressed + dictionary_memory)
        page_bytes += expanded
        raw_bytes += source.tell() - position + expanded
        raw = source.exact(compressed)
        if 4 in header:
            crc = header[4]
            if type(crc) is not int or not -(1 << 31) <= crc < (1 << 31):
                malformed()
            if binascii.crc32(raw) != crc & 0xFFFFFFFF:
                malformed()
        info = dictionary(header.get({0: 5, 2: 7, 3: 8}[kind]))
        if kind == 3 and type(info.get(7, True)) is not bool:
            malformed()
        prefix = integer(info, 5) + integer(info, 6) if kind == 3 else 0
        if prefix > expanded or prefix > compressed:
            malformed()
        if codec == 1 and (kind != 3 or info.get(7, True)):
            body = raw[:prefix] + snappy(raw[prefix:], expanded - prefix, meter.check)
        elif expanded == compressed:
            body = raw
        else:
            malformed()
        if kind == 2:
            if position != start or position >= data_start or dictionary_values is not None or integer(info, 2) != PLAIN:
                malformed()
            entries = integer(info, 1)
            if entries > expanded // 4:
                malformed()
            dictionary_memory = expanded * 3 + entries * 72
            meter.reserve(dictionary_memory + expanded + compressed)
            dictionary_values = list(plain(body, physical, entries, meter))
            continue
        if not data_found and position != data_start:
            malformed()
        data_found = True
        for value in page_values(body, info, kind, optional, physical, dictionary_values, rows - stored_rows, meter):
            encoded = nullable(value)
            meter.charge(len(encoded))
            encoded_values.update(encoded)
            decoded_bytes += len(encoded)
            max_value = max(max_value, len(encoded))
            stored_rows += 1
    if not data_found or stored_rows != rows or raw_bytes != integer(meta, 6):
        malformed()
    return encoded_values.digest(), page_bytes, decoded_bytes, max_value


def arrow_rows(pq, source, columns, groups, metadata_extent, batch_size, limits):
    try:
        # Metadata is preflighted from this descriptor. Arrow must also
        # reject a page checksum mismatch and avoid background prefetch.
        parquet = pq.ParquetFile(source, pre_buffer=False, page_checksum_verification=True,
                                 thrift_string_size_limit=max(metadata_extent, 1),
                                 thrift_container_size_limit=max(metadata_extent, 1))
    except TypeError:
        raise FetchedError("unavailable") from None
    if parquet.num_row_groups != len(groups):
        malformed()
    position = 0
    for group, (count, digests, max_values) in enumerate(groups):
        checks = [hashlib.sha256() for _ in columns]
        group_count = 0
        source.stored.meter.reserve(batch_size * (sum(max_values) * 4 + 128))
        for batch in parquet.iter_batches(batch_size=batch_size, row_groups=[group],
                                          columns=list(columns), use_threads=False):
            source.stored.meter.check()
            if batch.num_columns != len(columns) or set(batch.schema.names) != set(columns):
                malformed()
            arrays = [batch.column(batch.schema.get_field_index(column)) for column in columns]
            for row in range(batch.num_rows):
                values = []
                for array, expected, check in zip(arrays, columns.values(), checks):
                    value = array[row].as_py()
                    if value is not None:
                        if expected == "string" and not isinstance(value, str) or expected != "string" and type(value) is not int:
                            malformed()
                        value = str(value)
                        check_size(len(value.encode("utf-8")), limits.record_bytes)
                    check.update(nullable(value))
                    values.append(value)
                yield position, values[0], values[1] if len(values) == 2 else None
                position += 1
                group_count += 1
        if group_count != count or [check.digest() for check in checks] != digests:
            malformed()


def parquet_documents(stored, column, meter, basename, batch, result):
    try:
        import pyarrow.parquet as pq
    except ImportError:
        raise FetchedError("unavailable") from None
    if type(batch) is not int or batch < 1:
        malformed()
    while stored.read(65536):
        pass
    stored.checked()
    source = ParquetInput(stored)
    schema, inventory, extent = footer_contents(source)
    if column == "id" or (column,) not in schema or ("id",) not in schema and any(path[0] == "id" for path in schema):
        malformed()
    desired = {column: projection(schema[(column,)], column)}
    if ("id",) in schema:
        desired["id"] = projection(schema[("id",)], "id")

    groups = []
    page_bytes = decoded_bytes = 0
    for rows, chunks in inventory:
        digests, max_values = [], []
        for field in desired:
            digest, pages, decoded, maximum = projected_chunk(source, chunks[(field,)], schema[(field,)], rows, meter)
            page_bytes += pages
            decoded_bytes += decoded
            digests.append(digest)
            max_values.append(maximum)
        if "id" not in desired:
            meter.charge(rows)
            decoded_bytes += rows
        groups.append((rows, digests, max_values))
    digest = hashlib.sha256()
    try:
        for position, text, ident in arrow_rows(pq, source, desired, groups, extent, batch, meter.shared):
            digest.update(nullable(text))
            digest.update(nullable(ident))
            if text is not None and not blank(text):
                yield position, ident if ident is not None else f"{basename}:{position}", text
    except (OSError, RuntimeError, TypeError, ValueError) as error:
        if isinstance(error, FetchedError):
            raise
        malformed()
    result.update(row_groups=[rows for rows, _, _ in groups], id_type=desired.get("id", "absent"),
                  page_bytes=page_bytes, decoded_bytes=decoded_bytes, decoded_sha256=digest.hexdigest())
