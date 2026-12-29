"""Independent replay of the mined registration framing vectors."""
from pathlib import Path
from unittest import TestCase

from reference.py.nacre_ref.admission import Declaration
from reference.py.nacre_ref.capacity import Capacity, edit_limits
from reference.py.nacre_ref.edits import read_declaration
from reference.py.nacre_ref.nbe import H, Reader
from reference.py.nacre_ref.replay import replay
from reference.py.tests.checkpoints import network

ROOT = Path(__file__).resolve().parents[3]
FIXTURES = ROOT / "sidecar/test/fixtures"


class RegistrationFraming(TestCase):
    def test_mined_bodies_preserve_enrollment_decisions(self):
        net = network()
        skipped_header = (FIXTURES / "transport-framing-skipped.header").read_bytes()
        skipped = (FIXTURES / "skipped-registration.body").read_bytes()
        enrolled_header = (FIXTURES / "transport-framing-enrolled.header").read_bytes()
        enrolled = (FIXTURES / "transport-framing-enrolled.body").read_bytes()
        self.assertEqual((len(skipped), len(enrolled)), (5632, 5729))
        rejected = replay(net, net.parent, skipped, header=skipped_header).child
        self.assertEqual(rejected.registrations, ())
        accepted = replay(net, net.parent, enrolled, header=enrolled_header).child
        self.assertEqual(tuple(entry.commit.id for entry in accepted.registrations),
                         (H("commit", enrolled[3:-4]),))

    def test_declaration_framing_and_eligibility(self):
        empty = bytes([2]) + bytes(12)
        minimum = (FIXTURES / "rank-one-declaration.nbe").read_bytes()
        self.assertEqual(read_declaration(Reader(empty)), empty)
        self.assertEqual(len(minimum), 40)
        parsed = Declaration.read(Reader(minimum), edit_limits(Capacity()))
        self.assertEqual(len(parsed.uses), 1)
