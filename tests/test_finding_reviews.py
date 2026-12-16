import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from app.modules import hunting_results


class FindingReviewTests(unittest.TestCase):
    def test_review_is_upserted_and_tenant_scoped(self):
        with TemporaryDirectory() as directory:
            base = Path(directory)
            finding = {'rule_id': 'correlation.process_network', 'source': 'Network.json', 'row_number': 4}
            with hunting_results.connection(base) as db:
                db.execute('INSERT INTO imports VALUES (?,?,?,?,?,?)', ('result-1', 7, 'sha', 3, '2025-01-01T00:00:00+00:00', '{"sources":[{"source":"Network.json","rows":4}]}'))
            first = hunting_results.review_finding(base, 7, 'result-1', finding, 'confirmed', 'Проверено аналитиком', 11)
            second = hunting_results.review_finding(base, 7, 'result-1', finding, 'benign', 'Разрешённое ПО', 12)
            self.assertEqual(first['finding_key'], second['finding_key'])
            self.assertEqual(hunting_results.finding_reviews(base, 7, 'result-1')[0]['status'], 'benign')
            self.assertEqual(hunting_results.finding_reviews(base, 8, 'result-1'), [])

    def test_review_requires_valid_status_and_note(self):
        with TemporaryDirectory() as directory:
            base = Path(directory)
            with hunting_results.connection(base) as db:
                db.execute('INSERT INTO imports VALUES (?,?,?,?,?,?)', ('result-1', 7, 'sha', 3, '2025-01-01T00:00:00+00:00', '{"sources":[{"source":"s","rows":1}]}'))
            finding = {'rule_id': 'x', 'source': 's', 'row_number': 1}
            with self.assertRaises(ValueError):
                hunting_results.review_finding(base, 7, 'result-1', finding, 'invalid', 'note')
            with self.assertRaises(ValueError):
                hunting_results.review_finding(base, 7, 'result-1', finding, 'confirmed', 'x')


    def test_builtin_analysis_paths_are_supported(self):
        self.assertEqual(hunting_results.__name__, 'app.modules.hunting_results')
        from app.modules.hunting_analysis import BaselineReview
        self.assertEqual(BaselineReview.source_kind('results/Windows.System.Services/Analysis.json'), 'Services')
        self.assertEqual(BaselineReview.source_kind('results/Windows.System.TaskScheduler/Analysis.json'), 'Tasks')
        self.assertEqual(BaselineReview.source_kind('results/Windows.Sys.StartupItems/Analysis.json'), 'Startup')


if __name__ == '__main__':
    unittest.main()
