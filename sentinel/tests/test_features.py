"""Static feature extraction."""
import os
import unittest

from helpers import STEALER, make_pe, pe_with_strings
from sentinel import features


class Features(unittest.TestCase):
    def test_full_entropy_histogram(self):
        self.assertEqual(len(features.byte_entropy_histogram(os.urandom(10000))), 256)

    def test_fixed_dimension(self):
        self.assertEqual(len(features.extract(b"abc")[0]), len(features.extract(STEALER)[0]))

    def test_utf16_strings_found(self):
        _, f = features.extract(pe_with_strings(b"Login Data", b"Local State", b"logins.json", wide=True))
        self.assertIn("browser_creds", f.string_hits)

    def test_real_pe_is_parsed(self):
        _, f = features.extract(make_pe())
        self.assertTrue(f.is_pe)
        self.assertIsNone(f.parse_error)


if __name__ == "__main__":
    unittest.main()
