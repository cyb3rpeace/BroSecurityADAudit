import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from app.modules import hunting_results


class RetentionTests(unittest.TestCase):
    def test_retention_defaults_to_dry_run(self):
        with TemporaryDirectory() as directory:
            base = Path(directory)
            with hunting_results.connection(base) as db:
                db.execute('INSERT INTO imports VALUES (?,?,?,?,?,?)', ('old', 7, 'sha', 3, '2000-01-01T00:00:00+00:00', '{}'))
            archive = hunting_results.tenant_dir(base, 7) / 'old.zip'
            archive.write_bytes(b'abc')
            result = hunting_results.purge_retention_candidates(base, 7)
            self.assertTrue(result['dry_run'])
            self.assertTrue(archive.exists())
            self.assertIsNotNone(hunting_results.get_result(base, 7, 'old'))

    def test_retention_protects_non_terminal_pipeline_results(self):
        with TemporaryDirectory() as directory:
            base = Path(directory)
            with hunting_results.connection(base) as db:
                db.execute('INSERT INTO imports VALUES (?,?,?,?,?,?)', ('protected', 7, 'sha', 3, '2000-01-01T00:00:00+00:00', '{}'))
            archive = hunting_results.tenant_dir(base, 7) / 'protected.zip'
            archive.write_bytes(b'abc')
            from app.modules import hunting_pipeline
            job = hunting_pipeline.create_job(base, 7, None, None, 'protected')
            result = hunting_results.purge_retention_candidates(base, 7, dry_run=False)
            self.assertEqual(result['deleted'], [])
            self.assertEqual(result['skipped_protected'], ['protected'])
            self.assertTrue(archive.exists())

    def test_retention_delete_is_tenant_scoped(self):
        with TemporaryDirectory() as directory:
            base = Path(directory)
            for company in (7, 8):
                with hunting_results.connection(base) as db:
                    db.execute('INSERT INTO imports VALUES (?,?,?,?,?,?)', (f'old-{company}', company, 'sha', 3, '2000-01-01T00:00:00+00:00', '{}'))
                archive = hunting_results.tenant_dir(base, company) / f'old-{company}.zip'
                archive.write_bytes(b'abc')
            result = hunting_results.purge_retention_candidates(base, 7, dry_run=False)
            self.assertEqual(result['deleted'], ['old-7'])
            self.assertFalse((base / 'archives' / '7' / 'old-7.zip').exists())
            self.assertTrue((base / 'archives' / '8' / 'old-8.zip').exists())
            self.assertIsNotNone(hunting_results.get_result(base, 8, 'old-8'))


if __name__ == '__main__':
    unittest.main()
