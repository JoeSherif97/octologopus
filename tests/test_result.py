import unittest

from octologopus.result import UNKNOWN, Result


class ResultTests(unittest.TestCase):
    def test_defaults_are_unknown_and_empty(self):
        r = Result()
        self.assertEqual(r.family, UNKNOWN)
        self.assertEqual(r.product, UNKNOWN)
        self.assertEqual(r.record, UNKNOWN)
        self.assertEqual(r.confidence, 0.0)
        self.assertEqual(r.evidence, [])
        self.assertEqual(r.missing, [])
        self.assertEqual(r.warnings, [])

    def test_default_lists_are_not_shared(self):
        a = Result()
        b = Result()
        a.evidence.append("x")
        self.assertEqual(b.evidence, [])

    def test_to_dict_contains_all_fields(self):
        r = Result(family="windows", confidence=0.9, evidence=["magic"])
        d = r.to_dict()
        self.assertEqual(
            d,
            {
                "family": "windows",
                "product": UNKNOWN,
                "record": UNKNOWN,
                "confidence": 0.9,
                "evidence": ["magic"],
                "missing": [],
                "warnings": [],
            },
        )

    def test_confidence_above_one_is_rejected(self):
        with self.assertRaises(ValueError):
            Result(confidence=1.5)

    def test_confidence_below_zero_is_rejected(self):
        with self.assertRaises(ValueError):
            Result(confidence=-0.1)


if __name__ == "__main__":
    unittest.main()