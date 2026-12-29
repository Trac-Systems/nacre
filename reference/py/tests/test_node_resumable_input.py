from dataclasses import replace
import os
from tempfile import TemporaryDirectory
import tracemalloc
from unittest import TestCase

from reference.py.nacre_ref import service
from reference.py.nacre_ref.consensus import NET, Pending
from reference.py.nacre_ref.nbe import Z
from reference.py.nacre_ref.node_stream import Reservations, Resources


PART = service.PART_BYTES
DOMAIN = NET + Z
PEER = bytes([1]) * 32
BACKUP = bytes([2]) * 32


class CountedParts(service._Parts):
    reads = 0

    def __getitem__(self, offset):
        self.reads += 1
        return super().__getitem__(offset)


def copy_for(length):
    copy = service.Download(DOMAIN, PEER, 6, Z, length, (1 << 64) - 1)
    copy.parts = CountedParts(copy)
    return copy


def receive(copy, get, total, content, peer=PEER):
    reply = service.RouteMessage(1, 1, get.request, DOMAIN, peer, service.Data(get, total, content))
    copy.accept(get, reply)


class ResumableDownload(TestCase):
    def test_linear_cursor_visits(self):
        part = bytes(PART)
        for count in (1024, 2048):
            total = count * PART
            copy = copy_for(total)
            for index in range(count):
                offset = index * PART
                self.assertEqual(copy.missing(), offset)
                get = copy.get(index, offset)
                receive(copy, get, total, part)
                receive(copy, get, total, part)
            self.assertIsNone(copy.missing())
            self.assertIsNone(copy.missing())
            self.assertEqual(copy.parts.reads, count)
            print(f"{count} sequential parts, {copy.parts.reads} cursor visits")

    def test_sparse_eviction_and_source_change(self):
        full = bytes(PART)
        for last in (1, 2, 3):
            tail = bytes([9]) * last
            total = 2 * PART + last
            copy = copy_for(total)
            get = copy.get(1, 2 * PART)
            receive(copy, get, total, tail)
            receive(copy, get, total, tail)
            self.assertEqual(copy.missing(), 0)
            self.assertEqual(copy.parts.reads, 0)
            with self.assertRaisesRegex(ValueError, "conflicting download part"):
                receive(copy, get, total, bytes(last))
            for offset in (0, PART):
                receive(copy, copy.get(offset, offset), total, full)
            self.assertIsNone(copy.missing())
            self.assertEqual(copy.parts.reads, 3)
            del copy.parts[PART]
            self.assertEqual(copy.missing(), PART)
            self.assertIsNone(copy.finish())
            copy.parts |= {PART: full}
            self.assertIsNone(copy.missing())
            self.assertEqual(copy.parts.reads, 5)
            copy.restart_from(PEER)
            self.assertIsNone(copy.missing())
            copy.restart_from(BACKUP)
            self.assertEqual(copy.missing(), 0)
            with self.assertRaisesRegex(ValueError, "download scope"):
                receive(copy, get, total, tail)
            receive(copy, get, total, tail, BACKUP)
            self.assertEqual(copy.missing(), 0)

    def test_last_aligned_offset_and_unknown_probe(self):
        total = (1 << 64) - 1
        offset = total // PART * PART
        copy = copy_for(total)
        get = copy.get(1, offset)
        self.assertEqual(get.length, PART - 1)
        tail = bytes(get.length)
        for near in (offset - 1, offset + 1):
            with self.assertRaisesRegex(ValueError, "part alignment"):
                copy.get(1, near)
        with self.assertRaisesRegex(ValueError, "get range"):
            receive(copy, replace(get, length=PART), total, tail)
        receive(copy, get, total, tail)
        self.assertIsNone(copy.finish())
        unknown = copy_for(None)
        with self.assertRaisesRegex(ValueError, "unknown download range"):
            receive(unknown, get, total, tail)
        probe = unknown.get(1, 0)
        self.assertEqual(probe.length, PART)
        receive(unknown, probe, 3, b"end")
        self.assertEqual(unknown.finish(), b"end")
        unknown.restart_from(BACKUP)
        self.assertIsNone(unknown.total)

    def test_streamed_assembly_caps_transient_memory_and_handles_short_writes(self):
        total = 3 * PART + 3
        copy = copy_for(total)
        parts = [bytes([index]) * PART for index in range(3)] + [b"end"]

        class ShortWriter:
            def __init__(self, file):
                self.file = file

            def write(self, view):
                return self.file.write(view[:8192])

        with TemporaryDirectory() as directory:
            unit = os.statvfs(directory).f_frsize
            disk = ((total + unit - 1) // unit) * unit
            pool = Reservations(lambda: Resources(64 * 1024, disk, 1), directory)
            with pool.temporary(total) as output:
                self.assertFalse(copy.finish_into(ShortWriter(output)))
                self.assertEqual(os.fstat(output.fileno()).st_size, 0)
                with self.assertRaisesRegex(Pending, "local disk capacity"), pool.hold(disk=1):
                    self.fail("second writer exceeded the disk reservation")
                for index in (3, 0, 2, 1):
                    get = copy.get(index, index * PART)
                    receive(copy, get, total, parts[index])

                tracemalloc.start()
                try:
                    self.assertTrue(copy.finish_into(ShortWriter(output)))
                    streamed_peak = tracemalloc.get_traced_memory()[1]
                    tracemalloc.reset_peak()
                    blob = copy.finish()
                    joined_peak = tracemalloc.get_traced_memory()[1]
                finally:
                    tracemalloc.stop()

                self.assertLess(streamed_peak, 64 * 1024)
                self.assertGreaterEqual(joined_peak, total)
                self.assertEqual(os.fstat(output.fileno()).st_size, total)
                output.seek(0)
                for part in parts:
                    data = bytearray(len(part))
                    self.assertEqual(output.readinto(data), len(part))
                    self.assertEqual(data, part)
                self.assertEqual(output.readinto(bytearray(1)), 0)
                self.assertEqual(blob, b"".join(parts))
                print(f"sink bytes {total}, reserved disk {disk}, traced assembly peaks "
                      f"{streamed_peak} streamed / {joined_peak} contiguous")
            with pool.hold(disk=disk, files=1):
                pass
