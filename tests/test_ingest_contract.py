"""Archive contract checks that do not require a live Velociraptor collector."""
import io
import json
import unittest
import zipfile
from pathlib import Path
from tempfile import TemporaryDirectory

from app.modules.hunting_ingest import checked_members, MAX_EXPANDED, MAX_FILES


class IngestContractTests(unittest.TestCase):
    def test_outer_contract_member_names_are_posix_and_unique(self):
        payload = io.BytesIO()
        with zipfile.ZipFile(payload, 'w') as archive:
            archive.writestr('metadata.json', json.dumps({'Scheme': 'x509'}))
            archive.writestr('data.zip', b'placeholder')
        with zipfile.ZipFile(io.BytesIO(payload.getvalue())) as archive:
            members = checked_members(archive)
        self.assertEqual(set(members), {'metadata.json', 'data.zip'})

    def test_rejects_path_traversal(self):
        payload = io.BytesIO()
        with zipfile.ZipFile(payload, 'w') as archive:
            archive.writestr('../escape', b'x')
        with zipfile.ZipFile(io.BytesIO(payload.getvalue())) as archive:
            with self.assertRaises(ValueError):
                checked_members(archive)

    def test_rejects_backslash_and_absolute_names(self):
        for name in ('..\\escape', '/absolute', 'C:drive'):
            payload = io.BytesIO()
            with zipfile.ZipFile(payload, 'w') as archive:
                archive.writestr(name, b'x')
            with zipfile.ZipFile(io.BytesIO(payload.getvalue())) as archive:
                with self.subTest(name=name), self.assertRaises(ValueError):
                    checked_members(archive)

    def test_rejects_duplicate_members(self):
        payload = io.BytesIO()
        with zipfile.ZipFile(payload, 'w') as archive:
            archive.writestr('same', b'a')
            archive.writestr('same', b'b')
        with zipfile.ZipFile(io.BytesIO(payload.getvalue())) as archive:
            with self.assertRaises(ValueError):
                checked_members(archive)

    def test_rejects_file_count_limit(self):
        payload = io.BytesIO()
        with zipfile.ZipFile(payload, 'w') as archive:
            for index in range(MAX_FILES + 1):
                archive.writestr(f'file-{index}', b'x')
        with zipfile.ZipFile(io.BytesIO(payload.getvalue())) as archive:
            with self.assertRaises(ValueError):
                checked_members(archive)

    def test_rejects_expanded_size_limit(self):
        from types import SimpleNamespace
        archive = SimpleNamespace(infolist=lambda: [SimpleNamespace(
            filename='claimed-large', file_size=MAX_EXPANDED + 1,
            external_attr=0)])
        with self.assertRaises(ValueError):
            checked_members(archive)


if __name__ == '__main__':
    unittest.main()
