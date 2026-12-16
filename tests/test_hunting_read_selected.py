import unittest
from pathlib import Path

from app.modules.hunting_results import read_selected


class ReadSelectedTests(unittest.TestCase):
    def test_rejects_more_than_one_page_of_evidence(self):
        with self.assertRaises(ValueError):
            read_selected(Path("."), Path("."), 1, "a" * 32, [("results/a.json", 0)] * 201)

    def test_rejects_a_negative_row(self):
        with self.assertRaises(ValueError):
            read_selected(Path("."), Path("."), 1, "a" * 32, [("results/a.json", -1)])


if __name__ == "__main__":
    unittest.main()
