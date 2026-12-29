import os
import sys
import types
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import torch  # noqa: E402

import methods  # noqa: E402


def _indexed(device):
    if not isinstance(device, (int, torch.device)) or (isinstance(device, torch.device) and device.index is None):
        raise ValueError("Expected a torch.device with a specified index or an integer")
    return device


class CudaBudgetTest(unittest.TestCase):
    def test_bare_cuda_device_is_indexed_for_memory_calls(self):
        calls = []
        props = types.SimpleNamespace(total_memory=120e9)
        with mock.patch.object(torch.cuda, "current_device", return_value=0), \
                mock.patch.object(torch.cuda, "get_device_properties", side_effect=lambda d: (_indexed(d), props)[1]), \
                mock.patch.object(torch.cuda, "set_per_process_memory_fraction",
                                  side_effect=lambda f, d: calls.append((f, _indexed(d)))), \
                mock.patch.object(torch.cuda, "reset_peak_memory_stats", side_effect=_indexed), \
                mock.patch.object(torch.cuda, "max_memory_allocated", side_effect=lambda d: (_indexed(d), 7)[1]):
            budget = methods.Budget({"memory_gb": 30}, torch.device("cuda"))
            self.assertEqual(budget.cuda, torch.device("cuda", 0))
            self.assertAlmostEqual(calls[0][0], 0.25)
            self.assertEqual(budget.measured(), 7)


if __name__ == "__main__":
    unittest.main()
