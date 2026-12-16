import tempfile
import unittest
from pathlib import Path

from app.modules.hunting_profiles import create_profile, delete_profile, list_profiles


class ProfileDeleteTests(unittest.TestCase):
    def test_delete_removes_only_the_company_profile(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            row = create_profile(base, 1, "Базовый", "windows", ["host"], 600, 7)
            other = create_profile(base, 2, "Чужой", "linux", ["host"], 600, 7)
            self.assertFalse(delete_profile(base, 2, row["id"]))
            self.assertTrue(delete_profile(base, 1, row["id"]))
            self.assertFalse(delete_profile(base, 1, row["id"]))
            self.assertEqual([item["id"] for item in list_profiles(base, 2)], [other["id"]])
            with self.assertRaises(ValueError):
                delete_profile(base, 1, "not-a-profile")


if __name__ == "__main__":
    unittest.main()
