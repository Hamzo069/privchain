import io
import unittest

from privchain.report import _esc, make_pdf, proof_report


class ReportTest(unittest.TestCase):
    def test_escaping(self):
        self.assertEqual(_esc("a(b)c\\d ä"), b"a\\(b\\)c\\\\d \xe4")

    def test_pdf_structure(self):
        pdf = proof_report("x (1).pdf", "ab" * 32, [], {"complete": False}, None, True)
        self.assertTrue(pdf.startswith(b"%PDF-1.4") and pdf.rstrip().endswith(b"%%EOF"))
        xref = int(pdf.rsplit(b"startxref\n", 1)[1].split()[0])
        self.assertTrue(pdf[xref:].startswith(b"xref"))      # offsets are consistent
        self.assertIn(b"x \\(1\\).pdf", make_pdf([("mono", "x (1).pdf")]))  # Courier text is escaped


if __name__ == "__main__":
    unittest.main()
