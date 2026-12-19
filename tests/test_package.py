import unittest

import octologopus


class PackageTests(unittest.TestCase):
    def test_version_is_defined(self):
        self.assertTrue(octologopus.__version__)


if __name__ == "__main__":
    unittest.main()