import tempfile
import unittest
from pathlib import Path

from openpyxl import load_workbook

from app.modules.hunting_reports import build_pdf, build_xlsx


class HuntingReportTests(unittest.TestCase):
    def setUp(self):
        self.result = {'id': 'r1', 'sha256': 'abc', 'created_at': '2026-01-01T00:00:00+00:00'}
        self.analysis = {
            'ruleset': 'test', 'verdict': 'not_determined', 'matched_rules': 1,
            'rows_reviewed': {'Network': 2},
            'findings': [{'rule_id': 'network.public_peer', 'title': 'Public peer', 'triage_level': 'medium', 'classification': 'observation', 'risk_score': 40, 'confidence': .5, 'source': 'Network.json', 'row_number': 2, 'reason': 'Check it'}],
            'triage_summary': {'timeline': [{'timestamp': '2026-01-01T00:00:00+00:00', 'source': 'Network.json', 'row_number': 2}], 'correlations': {'process_network': 1, 'process_persistence': 0}},
        }

    def test_xlsx_contains_structured_sheets(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'report.xlsx'
            build_xlsx(path, self.result, self.analysis, [{'finding_key': 'network.public_peer|Network.json|2', 'status': 'confirmed', 'note': 'Reviewed'}])
            workbook = load_workbook(path, read_only=True)
            try:
                self.assertEqual(set(workbook.sheetnames), {'Overview', 'Findings', 'Timeline', 'Correlations'})
                self.assertEqual(workbook['Findings']['J2'].value, 'confirmed')
            finally:
                workbook.close()

    def test_excel_evidence_and_notes_are_literal_strings(self):
        self.analysis['findings'][0]['reason'] = '=HYPERLINK("https://example.invalid", "click")'
        reviews = [{'finding_key': 'network.public_peer|Network.json|2', 'note': '=1+1'}]
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'report.xlsx'
            build_xlsx(path, self.result, self.analysis, reviews)
            workbook = load_workbook(path)
            try:
                for address in ('I2', 'K2'):
                    self.assertEqual(workbook['Findings'][address].data_type, 's')
                    self.assertTrue(workbook['Findings'][address].value.startswith('='))
            finally:
                workbook.close()

    def test_pdf_escapes_untrusted_markup_and_supports_cyrillic(self):
        from app.modules.hunting_reports import _pdf_text, _pdf_font
        from reportlab.pdfbase import pdfmetrics
        text = '<img src="file:///secret"/> & Проверено'
        self.assertIn('&lt;img', _pdf_text(text))
        self.assertNotIn('<img', _pdf_text(text))
        font = pdfmetrics.getFont(_pdf_font())
        self.assertIn(ord('П'), font.face.charToGlyph)
        self.analysis['findings'][0]['reason'] = text
        self.analysis['ruleset'] = '<broken>'
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'report.pdf'
            build_pdf(path, self.result, self.analysis, [])
            self.assertTrue(path.read_bytes().startswith(b'%PDF'))

    def test_pdf_is_written(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'report.pdf'
            build_pdf(path, self.result, self.analysis, [])
            self.assertTrue(path.exists())
            self.assertGreater(path.stat().st_size, 100)


if __name__ == '__main__':
    unittest.main()
