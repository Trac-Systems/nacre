"""Integer growth charges and growth plans sized without model weights."""

import json
import math
import os
import tempfile
import unittest

from common import run_trainer

import apply as applying
import growth
import layout


class GrowthChargeTest(unittest.TestCase):
    def test_charge_vectors(self):
        for size, added, charge in (
                (549913472, 5499134, 1074), (549913472, 54991347, 10733), (549913472, 549913472, 107322),
                (549913472, 786945, 154), (5499134720, 549913472, 4982), (10**12, 10**11, 880),
                (100, 1, 1), (100, 0, 0), (100, -1, 0)):
            with self.subTest(size=size, added=added):
                self.assertEqual(growth.growth_charge(size, size + added), charge)

    def test_default_growth_halves_to_within_a_stride_and_keeps_a_positive_floor(self):
        for profile in ("tiny", "nacre"):
            with self.subTest(profile=profile):
                model = growth.shape_model(layout.Config(profile))
                normal = growth.fit(model, None, 1.0)
                half = growth.fit(model, None, 0.5)
                smallest = growth.fit(model, None, 1e-20)
                self.assertEqual(normal["structure"], [{"op": "add_layer"}])
                self.assertGreater(smallest["added_cells"], 0)
                self.assertEqual(normal["minimum_scale"], smallest["added_cells"] / normal["added_cells"])
                self.assertEqual(smallest, growth.fit(model, None, normal["minimum_scale"]))
                step, = half["structure"]
                self.assertEqual(step["op"], "widen")
                first, _ = growth.step_minimum(model.config, step)
                stride_cells = growth.measure(model, [{**step, "to": first}])["added_cells"]
                self.assertLessEqual(half["added_cells"], normal["added_cells"] // 2)
                self.assertLess(normal["added_cells"] // 2 - half["added_cells"], stride_cells)
                self.assertEqual({key: smallest[key] for key in ("added_cells", "charge")},
                                 growth.measure(model, smallest["structure"]))

    def test_fit_growth_command_scales_requested_width(self):
        config = layout.Config("nacre")
        step = {"op": "widen", "layer": 0, "to": 4096}
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "inspection.json")
            with open(path, "w") as handle:
                json.dump({"growth_layout": config.to_json(), "V": config.V, "parameters": 549913472}, handle)
            code, result, _, stderr = run_trainer("fit-growth", "--inspection", path, "--scale", "0.5",
                                                  "--structure", json.dumps([step]))
        self.assertEqual(code, 0, stderr)
        self.assertEqual(result["structure"], [{**step, "to": 2816}])
        self.assertEqual((result["added_cells"], result["charge"]), (1966080, 384))

    def test_requested_growth_keeps_a_legal_step_below_its_first_stride(self):
        model = growth.shape_model(layout.Config("nacre"))
        structure = [{"op": "grow", "axis": 0, "layer": None, "to": 768}]
        fitted = growth.fit(model, structure, 1e-20)
        self.assertEqual((fitted["added_cells"], fitted["charge"]), (16896, 4))
        self.assertEqual(fitted, growth.fit(model, structure, fitted["minimum_scale"]))

    def test_ordered_steps_charge_stored_cells_including_disabled_experts_and_bypassed_layers(self):
        model = growth.shape_model(layout.Config("nacre"))
        structure = [{"op": "grow", "axis": 0, "layer": None, "to": 768},
                     {"op": "add_layer"}, {"op": "allocate", "layer": 16, "slot": 32},
                     {"op": "widen", "layer": 16, "to": 528}]
        result = growth.fit(model, structure, 1.0)
        self.assertEqual(result["structure"], structure)
        with __import__("torch").device("meta"):
            child = applying.apply(model, structure)
        child_size = sum(math.prod(shape) for _, shape in layout.tensor_table(child.config))
        self.assertEqual(result["added_cells"], child_size - 549913472)
        self.assertEqual(result["charge"], growth.growth_charge(549913472, child_size))
        smaller = growth.fit(model, structure, 0.5)
        self.assertGreater(smaller["added_cells"], 0)
        self.assertLessEqual(smaller["added_cells"], result["added_cells"] // 2)


if __name__ == "__main__":
    unittest.main()
