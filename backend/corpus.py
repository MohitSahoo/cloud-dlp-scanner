"""Deterministic envelopes for exercising the five production extractors."""

import csv
import io
import json
from docx import Document
from pypdf import PdfWriter
from pypdf.generic import DecodedStreamObject, NameObject


def encode(fmt, text):
    if fmt == "txt":
        return text.encode()
    if fmt == "json":
        return json.dumps({"records": [{"memo": text}]}).encode()
    if fmt == "csv":
        stream = io.StringIO()
        csv.writer(stream).writerow(["memo", text])
        return stream.getvalue().encode()
    out = io.BytesIO()
    if fmt == "docx":
        doc = Document()
        doc.add_table(rows=1, cols=1).cell(0, 0).text = text
        doc.save(out)
    else:
        doc = PdfWriter()
        page = doc.add_blank_page(width=600, height=800)
        stream = DecodedStreamObject()
        stream.set_data(b"BT (" + text.encode("ascii") + b") Tj ET")
        page[NameObject("/Contents")] = stream
        doc.write(out)
    return out.getvalue()
