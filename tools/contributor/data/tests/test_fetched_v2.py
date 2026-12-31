import bz2
import binascii
import gzip
import hashlib
import importlib.util
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import types
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))


def varint(number):
    result = bytearray()
    while number >= 128:
        result.append((number & 127) | 128)
        number >>= 7
    result.append(number)
    return bytes(result)


def compact_integer(number):
    return varint((number << 1) ^ (number >> 63))


def compact_bytes(value):
    return varint(len(value)) + value


def compact_list(kind, *rows):
    assert len(rows) < 15
    return bytes((len(rows) << 4 | kind,)) + b"".join(rows)


def compact_fields(*fields):
    result = bytearray()
    previous = 0
    for field, kind, value in fields:
        assert 0 < field - previous < 16
        result.append(((field - previous) << 4) | kind)
        result.extend(value)
        previous = field
    return bytes(result) + b"\0"


def parquet_fixture(*, compressed=False, bad_crc=False, external=False, dictionary=False, bad_index=False):
    """Two real flat row groups with compact footer and checked page bodies."""
    data = bytearray(b"PAR1")
    groups = []
    root = compact_fields((4, 8, compact_bytes(b"schema")), (5, 5, compact_integer(1)))
    leaf = compact_fields((1, 5, compact_integer(6)), (3, 5, compact_integer(1)),
                          (4, 8, compact_bytes(b"text")), (6, 5, compact_integer(0)))

    def page(kind, body, info):
        stored = bytes((len(body), (len(body) - 1) << 2)) + body if compressed else body
        assert not compressed or 0 < len(body) <= 60
        crc = binascii.crc32(stored) ^ int(bad_crc)
        if crc >= 2 ** 31:
            crc -= 2 ** 32
        header = compact_fields((1, 5, compact_integer(kind)), (2, 5, compact_integer(len(body))),
                                (3, 5, compact_integer(len(stored))), (4, 5, compact_integer(crc)),
                                (5 if kind == 0 else 7, 12, info))
        data.extend(header + stored)
        return len(header) + len(body), len(header) + len(stored)

    for values, levels in (((b" ",), 2), (("é".encode(), b"A\r\n"), 3)):
        dictionary_offset = len(data)
        plain = b"".join(struct.pack("<I", len(value)) + value for value in values)
        expanded = stored = 0
        if dictionary:
            info = compact_fields((1, 5, compact_integer(len(values))), (2, 5, compact_integer(0)))
            expanded, stored = page(2, plain, info)
            # One bit per index, bit-packed in groups of eight.
            plain = bytes((1, 3, 3 if bad_index else 2 if len(values) == 2 else 0))
        offset = len(data)
        body = b"\x02\0\0\0\x03" + bytes((levels,)) + plain
        info = compact_fields((1, 5, compact_integer(2)), (2, 5, compact_integer(8 if dictionary else 0)),
                              (3, 5, compact_integer(3)), (4, 5, compact_integer(3)))
        page_expanded, page_stored = page(0, body, info)
        expanded += page_expanded
        stored += page_stored
        metadata = compact_fields((1, 5, compact_integer(6)),
                                  (2, 9, compact_list(5, b"\0", b"\x06")),
                                  (3, 9, compact_list(8, compact_bytes(b"text"))),
                                  (4, 5, compact_integer(int(compressed))), (5, 6, compact_integer(2)),
                                  (6, 6, compact_integer(expanded)), (7, 6, compact_integer(stored)),
                                  (9, 6, compact_integer(offset)),
                                  *([(11, 6, compact_integer(dictionary_offset))] if dictionary else []))
        fields = [(1, 8, compact_bytes(b"external.parquet"))] if external else []
        chunk = compact_fields(*fields, (2, 6, compact_integer(0)), (3, 12, metadata))
        groups.append(compact_fields((1, 9, compact_list(12, chunk)), (2, 6, compact_integer(expanded)),
                                     (3, 6, compact_integer(2))))
    footer = compact_fields((1, 5, compact_integer(1)), (2, 9, compact_list(12, root, leaf)),
                            (3, 6, compact_integer(4)), (4, 9, compact_list(12, *groups)))
    return bytes(data) + footer + struct.pack("<I", len(footer)) + b"PAR1"


class FetchedTransformTest(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))

    def row(self, name, data, codec, form, **fields):
        path = self.root / name
        path.write_bytes(data)
        path.chmod(0o600)
        return {"path": name, "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest(),
                "codec": codec, "format": form, **fields}

    def read(self, row, chunk=65536, batch=128, budget=None, **limits):
        from fetched_v2 import Budget, file_documents

        defaults = {"output_bytes": 1 << 20, "ratio": 1000, "record_bytes": 1 << 16, "depth": 64}
        result = {}
        records = list(file_documents(self.root, row, budget or Budget(defaults | limits),
                                      result, chunk_size=chunk, batch_size=batch))
        return records, result["result"]

    def test_published_compressed_vectors_are_byte_exact_at_every_boundary(self):
        tree = {"message_tree_id": "t", "prompt": {"message_id": "p", "role": "prompter", "text": "p",
                "replies": [{"role": "assistant", "rank": rank, "text": text}
                            for rank, text in [(None, "b"), (0, "a"), (0, "c")]]}}
        wiki_first = (b'<m:mediawiki xmlns:m="http://www.mediawiki.org/xml/export-0.11/">'
                      b"<m:page><m:title>Talk</m:title><m:ns>1</m:ns></m:page>"
                      b"<m:page><m:title>Other</m:title><m:ns>0</m:ns><m:redirect/></m:page>"
                      b"<m:page><m:title>X&am")
        wiki_last = (b"p;Y</m:title><m:ns>0</m:ns><m:revision><m:text>[[A|B]] &amp;lt;\r\n"
                     b"<![CDATA[<i>]]></m:text></m:revision></m:page></m:mediawiki>")
        cases = [
            (self.row("a.txt.gz", b"".join(gzip.compress(raw) for raw in (b"A\r", b"\n\xc3", b"\xa9\r")),
                      "gzip-v1", "text-v1"), [(0, "a.txt.gz", "A\né\n")], 3,
             "c6e72b942fc5361764bda38bbf529d4c755048108b4c097c09d235f86faa2208"),
            (self.row("q.jsonl.gz", gzip.compress(b'\n{"text":"x\\ry"}\n'), "gzip-v1", "jsonl-v1"),
             [(1, "q.jsonl.gz:1", "x\ry")], 1,
             "98d22cf7198dd7a52ec06d156d9a5f18c0b647348746d4833f4c86a00c4cbc1d"),
            (self.row("t.trees.jsonl.gz", gzip.compress(json.dumps(tree).encode()), "gzip-v1", "trees-v1"),
             [(0, "t", "User: p\n\nAssistant: a")], 1,
             "16e5e123f41f976ecbb2ef656edee8355909a443d59403abd2fb2b8754ee4be4"),
            (self.row("wiki.xml-p2p9.bz2", b"".join(bz2.compress(raw) for raw in (wiki_first, b"", wiki_last)),
                      "bzip2-v1", "mediawiki-v1"), [(2, "X&Y", "[[A|B]] &lt;\n<i>")], 3,
             "90039b8941c66fe9a2315f94d2c2e07cf4b8bfd964aa5fef4a810c9baf100e69"),
        ]
        for row, expected, members, digest in cases:
            for chunk in (1, 17, 65536):
                with self.subTest(path=row["path"], chunk=chunk):
                    records, result = self.read(row, chunk=chunk)
                    self.assertEqual(records, expected)
                    self.assertEqual(result["members"], members)
                    self.assertEqual(result["records"], len(expected))
                    self.assertEqual(result["records_sha256"], digest)

    def test_two_pass_allowance_includes_all_decoded_bytes(self):
        from fetched_v2 import Budget

        row = self.row("a.txt.gz", gzip.compress(b"A\r\n\xc3\xa9\r"), "gzip-v1", "text-v1")
        for available in (12, 11):
            budget = Budget(dict(output_bytes=available, ratio=3, record_bytes=13, depth=2))
            self.read(row, budget=budget)
            if available == 12:
                self.read(row, budget=budget)
            else:
                with self.assertRaisesRegex(ValueError, "too-large"):
                    self.read(row, budget=budget)

    def test_rejects_junk_trailers_and_enforces_member_ratio(self):
        for codec, suffix, compress in (("gzip-v1", ".gz", gzip.compress), ("bzip2-v1", ".bz2", bz2.compress)):
            good = compress(b"hello")
            for tail in (b"\0", b"junk", good[:-1]):
                row = self.row("a.txt" + suffix, good + tail, codec, "text-v1")
                with self.subTest(codec=codec, tail=tail[-5:]), self.assertRaisesRegex(ValueError, "malformed"):
                    self.read(row, chunk=1)
            encoded = compress(b"x" * 2048) + compress(bytes(range(128)))
            row = self.row("a.txt" + suffix, encoded, codec, "text-v1")
            with self.assertRaisesRegex(ValueError, "too-large"):
                self.read(row, ratio=30)

    def test_structured_input_rejects_invalid_skipped_data(self):
        for name, form, raw, expected in (
            ("a.jsonl", "jsonl-v1", b'{"a":1,"\\u0061":2}\n', "malformed"),
            ("a.jsonl", "jsonl-v1", b'{"ignored":"\\ud800"}\n', "malformed"),
            ("a.jsonl", "jsonl-v1", b'{"text":"x","id":-0}\n', "malformed"),
            ("a.jsonl", "jsonl-v1", b'{"ignored":"\xff"}\n', "malformed"),
            ("a.json", "json-v1", b'{"data":[],"ignored":[NaN]}', "malformed"),
            ("a.json", "json-v1", b'{"data":[{"more":[[]]}]}', "too-large"),
            ("a.xml", "mediawiki-v1", b"<!DOCTYPE mediawiki><mediawiki/>", "malformed"),
            ("a.xml", "mediawiki-v1",
             b"<mediawiki><page><title>x</title><ns>1</ns><revision/><revision/></page></mediawiki>", "malformed"),
        ):
            row = self.row(name, raw, "none-v1", form)
            with self.subTest(raw=raw), self.assertRaisesRegex(ValueError, expected):
                self.read(row, chunk=1, depth=4)

    def test_parquet_unavailable_is_a_closed_failure(self):
        if importlib.util.find_spec("pyarrow") is not None:
            self.skipTest("pyarrow is installed")
        row = self.row("p.parquet", b"PAR1invalidPAR1", "none-v1", "parquet-v1", column="text")
        with self.assertRaisesRegex(ValueError, "unavailable"):
            self.read(row)

    def test_physical_parquet_preflight_checks_codecs_pages_and_dictionary_indices(self):
        from fetched_parquet import ParquetInput, footer_contents, nullable, projected_chunk
        from fetched_v2 import Budget, StoredFile

        for options in ({}, {"compressed": True}, {"dictionary": True}, {"dictionary": True, "bad_index": True},
                        {"bad_crc": True}, {"external": True}):
            with self.subTest(options=options):
                raw = parquet_fixture(**options)
                row = self.row("p.parquet", raw, "none-v1", "parquet-v1", column="text")
                budget = Budget(dict(output_bytes=4096, ratio=3, record_bytes=64, depth=8))
                path = self.root / row["path"]

                def preflight():
                    with path.open("rb") as handle:
                        meter = budget.file(row["bytes"])
                        source = ParquetInput(StoredFile(path, row, handle, meter))
                        schema, groups, _ = footer_contents(source)
                        return [projected_chunk(source, chunks[("text",)], schema[("text",)], n, meter)
                                for n, chunks in groups]

                if options.keys() & {"bad_index", "bad_crc", "external"}:
                    with self.assertRaisesRegex(ValueError, "malformed"):
                        preflight()
                else:
                    results = preflight()
                    streams = [(None, " "), ("é", "A\r\n")]
                    self.assertEqual(len(results), len(streams))
                    for (digest, pages, decoded, _), values in zip(results, streams):
                        expected = b"".join(nullable(value) for value in values)
                        self.assertEqual((digest, decoded), (hashlib.sha256(expected).digest(), len(expected)))
                        self.assertGreater(pages, 0)

    def test_parquet_frames_and_limits_match_the_preflighted_projection(self):
        arrow = types.ModuleType("pyarrow")
        arrow.parquet = types.ModuleType("pyarrow.parquet")
        row = self.row("p.parquet", parquet_fixture(dictionary=True), "none-v1", "parquet-v1", column="text")
        values = [(0, None, None), (1, " ", None), (2, "é", None), (3, "A\r\n", None)]
        from fetched_parquet import parquet_documents

        with patch.dict(sys.modules, {"pyarrow": arrow, "pyarrow.parquet": arrow.parquet}):
            with patch(f"{parquet_documents.__module__}.arrow_rows", return_value=iter(values)):
                records, result = self.read(row, chunk=1)
            self.assertEqual(records, [(2, "p.parquet:2", "é"), (3, "p.parquet:3", "A\r\n")])
            self.assertEqual(result["decoded_bytes"], 38)
            self.assertEqual(result["decoded_sha256"],
                             "a2c38e4ca4dea0e314f6f4466ab511efbc2ffeb46893ec9a8492cc7d135cf471")
            self.assertEqual(result["records_sha256"],
                             "ed4cb28a7d19b01e21ee027c2248291f48fc981410d9f1f6eab5b8fe384b06fe")
            with patch(f"{parquet_documents.__module__}.arrow_rows", return_value=iter(values)) as batches:
                with self.assertRaisesRegex(ValueError, "too-large"):
                    self.read(row, output_bytes=result["page_bytes"] + 37)
                batches.assert_not_called()

    def test_json_array_positions_and_integer_identifiers_preserve_spelling(self):
        data = (b'{"metadata":[{"info":"validated"}],"data":[{"text":null},'
                b'{"id":-900719925474099300001,"text":" x "}]}')
        row = self.row("a.json", data, "none-v1", "json-v1")
        records, _ = self.read(row, chunk=1)
        self.assertEqual(records, [(1, "-900719925474099300001", " x ")])

    @unittest.skipUnless(importlib.util.find_spec("pyarrow"), "pyarrow is unavailable")
    def test_published_parquet_vector_with_projected_batches(self):
        import pyarrow as pa
        import pyarrow.parquet as pq

        path = self.root / "p.parquet"
        pq.write_table(pa.table({"text": pa.array([None, " ", "é", "A\r\n"])}), path, row_group_size=2,
                       compression="NONE", write_statistics=False, write_page_checksum=True)
        row = self.row(path.name, path.read_bytes(), "none-v1", "parquet-v1", column="text")
        for batch in (1, 7):
            docs, result = self.read(row, batch=batch)
            self.assertEqual(docs, [(2, "p.parquet:2", "é"), (3, "p.parquet:3", "A\r\n")])
            self.assertEqual(result["row_groups"], [2, 2])
            self.assertEqual(result["id_type"], "absent")
            self.assertEqual(result["decoded_bytes"], 38)
            self.assertEqual(result["decoded_sha256"],
                             "a2c38e4ca4dea0e314f6f4466ab511efbc2ffeb46893ec9a8492cc7d135cf471")
            self.assertEqual(result["records_sha256"],
                             "ed4cb28a7d19b01e21ee027c2248291f48fc981410d9f1f6eab5b8fe384b06fe")

    def test_prepare_cli_exposes_fetch_limits(self):
        result = subprocess.run([sys.executable, "-I", str(Path(__file__).resolve().parents[1] / "prepare.py"),
                                 "--help"], check=True, capture_output=True)
        self.assertIn(b"--fetch-limits", result.stdout)
