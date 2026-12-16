import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from app.modules import hunting_results


class IntegrityTests(unittest.TestCase):
    def test_integrity_detects_missing_and_modified_archives(self):
        with TemporaryDirectory() as directory:
            base = Path(directory)
            with hunting_results.connection(base) as db:
                db.execute('INSERT INTO imports VALUES (?,?,?,?,?,?)', ('missing', 7, '02', 1, '2025-01-01T00:00:00+00:00', '{}'))
                db.execute('INSERT INTO imports VALUES (?,?,?,?,?,?)', ('modified', 7, '01', 1, '2025-01-01T00:00:00+00:00', '{}'))
            archive = hunting_results.tenant_dir(base, 7) / 'modified.zip'
            archive.write_bytes(b'x')
            with hunting_results.connection(base) as db:
                db.execute('UPDATE imports SET sha256=? WHERE id=?', ('03', 'modified'))
            result = hunting_results.verify_integrity(base, 7)
            self.assertEqual(result['checked'], 2)
            self.assertEqual(result['valid'], 0)
            self.assertEqual({item['issue'] for item in result['invalid']}, {'missing_archive', 'sha256_mismatch'})

    def test_integrity_is_tenant_scoped(self):
        with TemporaryDirectory() as directory:
            base = Path(directory)
            with hunting_results.connection(base) as db:
                db.execute('INSERT INTO imports VALUES (?,?,?,?,?,?)', ('other', 8, '00', 1, '2025-01-01T00:00:00+00:00', '{}'))
            result = hunting_results.verify_integrity(base, 7)
            self.assertEqual(result['checked'], 0)


if __name__ == '__main__':
    unittest.main()
