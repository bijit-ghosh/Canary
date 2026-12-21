import json
import math
import unittest
from pathlib import Path

from canary_assurance import canonical_json

VECTORS = json.loads((Path(__file__).resolve().parents[2] / "packages/sdk/test/canonical-vectors.json").read_text("utf-8"))


class CanonicalJsonTest(unittest.TestCase):
    def test_matches_the_vectors_shared_with_the_javascript_sdk(self):
        for case in VECTORS["valid"]:
            self.assertEqual(canonical_json(case["input"]), case["expected"])

    def test_rejects_values_without_an_exact_json_form(self):
        for text in VECTORS["invalid"]:
            with self.assertRaises(TypeError, msg=text):
                canonical_json(json.loads(text))
        for value in ({"n": math.nan}, {"s": {1, 2}}, {1: "non-string key"}, {"b": b"bytes"}, 2**60):
            with self.assertRaises(TypeError):
                canonical_json(value)
        cycle: dict = {}
        cycle["self"] = cycle
        with self.assertRaisesRegex(TypeError, "cycle"):
            canonical_json(cycle)

    def test_tuples_serialize_as_arrays(self):
        self.assertEqual(canonical_json({"pair": (1, "two")}), '{"pair":[1,"two"]}')
