import io
import unittest

from docx import Document
from pypdf import PdfWriter
from pypdf.generic import DecodedStreamObject, NameObject

from backend.detection import BUILTINS, analyze, extract


class Formats(unittest.TestCase):
    def test_docx_table_and_pdf_page_are_extracted(self):
        document = Document()
        document.add_table(rows=1, cols=1).cell(0, 0).text = "4111 1111 1111 1111"
        docx = io.BytesIO()
        document.save(docx)
        units, partial = extract("report.docx", docx.getvalue())
        self.assertFalse(partial)
        self.assertEqual(analyze(units, BUILTINS)[0]["rule"], "card")

        pdf = PdfWriter()
        page = pdf.add_blank_page(width=100, height=100)
        stream = DecodedStreamObject()
        stream.set_data(b"BT (4111 1111 1111 1111) Tj ET")
        page[NameObject("/Contents")] = stream
        pdf.add_blank_page(width=100, height=100)
        output = io.BytesIO()
        pdf.write(output)
        units, partial = extract("report.pdf", output.getvalue())
        self.assertTrue(partial)
        self.assertEqual(analyze(units, BUILTINS)[0]["location"], "page 1")

    def test_nested_json_and_quoted_multiline_csv(self):
        for name, data in [
            ("a.json", b'{"account":[{"card":4111111111111111}]}'),
            ("a.csv", b'"line one, quoted\n4111 1111 1111 1111",active'),
        ]:
            with self.subTest(name=name):
                units, partial = extract(name, data)
                self.assertFalse(partial)
                self.assertEqual(len(analyze(units, BUILTINS)), 1)
