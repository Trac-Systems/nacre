from itertools import groupby
import os
from pathlib import Path
from unittest import TestCase

from reference.py.nacre_ref.randomx import DEFAULT_LIBRARY, LightVm


FIXTURE = (
    Path(__file__).resolve().parents[3]
    / "crates/nacre-randomx/tests/fixtures/known-answers.tsv"
)


def _vector(line):
    return tuple(bytes.fromhex(column) for column in line.split("\t"))


class RandomXVectors(TestCase):
    def test_known_answers(self):
        if "NACRE_RANDOMX_LIB" not in os.environ and not DEFAULT_LIBRARY.is_file():
            self.skipTest("build nacre-randomx or set NACRE_RANDOMX_LIB to test the adapter")
        lines = FIXTURE.read_text(encoding="ascii").splitlines()
        stock = next(_vector(line.removeprefix("# stock\t")) for line in lines
                     if line.startswith("# stock\t"))
        vectors = [_vector(line) for line in lines if not line.startswith("#")]
        self.assertEqual(len(vectors), 6)
        for key, group in groupby(vectors, key=lambda row: row[0]):
            with LightVm(key) as vm:
                for _, data, expected in group:
                    with self.subTest(key=key.hex(), length=len(data), digest=expected.hex()):
                        result = vm.hash(data)
                        self.assertEqual(result, expected)
                        if (key, data) == stock[:2]:
                            self.assertNotEqual(result, stock[2])
            with self.assertRaisesRegex(RuntimeError, "closed"):
                vm.hash(b"")

    def test_rejects_wrong_key_length(self):
        with self.assertRaisesRegex(ValueError, "32 bytes"):
            LightVm(bytes(31))
