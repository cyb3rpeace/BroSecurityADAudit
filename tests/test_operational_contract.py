import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from app.modules import hunting_pipeline, hunting_results


class OperationalContractTests(unittest.TestCase):
    def test_integrity_reports_valid_archive(self):
        with TemporaryDirectory() as directory:
            base = Path(directory)
            archive = hunting_results.tenant_dir(base, 7) / 'valid.zip'
            archive.write_bytes(b'abc')
            import hashlib
            with hunting_results.connection(base) as db:
                db.execute('INSERT INTO imports VALUES (?,?,?,?,?,?)', ('valid', 7, hashlib.sha256(b'abc').hexdigest(), 3, '2025-01-01T00:00:00+00:00', '{}'))
            report = hunting_results.verify_integrity(base, 7)
            self.assertEqual(report['valid'], 1)
            self.assertFalse(report['invalid'])

    def test_queue_claim_is_idempotent_after_completed(self):
        with TemporaryDirectory() as directory:
            base = Path(directory)
            job = hunting_pipeline.create_job(base, 7, None, None, 'result')
            hunting_pipeline.advance(base, 7, job['id'], 'completed', 'done')
            self.assertEqual(hunting_pipeline.queue_job(base, 7, job['id'])['status'], 'completed')


if __name__ == '__main__':
    unittest.main()
