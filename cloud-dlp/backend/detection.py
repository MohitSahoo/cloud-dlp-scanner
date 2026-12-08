import csv
import io
import json
import os
import re
import zipfile
from pathlib import Path

import regex

ROOT = Path(__file__).resolve().parents[1]
BUILTINS = json.loads((ROOT / "config/builtins.json").read_text())
BASE = {rule["id"]: rule for rule in BUILTINS}
ATOM = re.compile(
    r"(?:\[\^?(?:[A-Za-z0-9 _-]|\\[.\-\]])+\]|\\[b.\\+*?(){}\[\]|^-]|[A-Za-z0-9 _:@#/-])(?:[+*?]|\{[0-9]{1,3}(?:,[0-9]{1,3})?\})?"
)
D = [
    "0123456789",
    "1234067895",
    "2340178956",
    "3401289567",
    "4012395678",
    "5987604321",
    "6598710432",
    "7659821043",
    "8765932104",
    "9876543210",
]
P = [
    "0123456789",
    "1576283094",
    "5803796142",
    "8916043527",
    "9453126870",
    "4286573901",
    "2793806415",
    "7046913258",
]
LIMIT = 10 * 1024 * 1024
SUPPORTED_SUFFIXES = frozenset({".txt", ".csv", ".json", ".pdf", ".docx"})


def validate(rules):
    if not isinstance(rules, list) or not 1 <= len(rules) <= 100:
        raise ValueError("Publish between 1 and 100 rules.")
    ids, names, patterns = set(), set(), set()
    for rule in rules:
        if (
            not isinstance(rule, dict)
            or set(rule) != {"id", "name", "pattern", "validator"}
            or any(not isinstance(v, str) for v in rule.values())
        ):
            raise ValueError("Invalid rule fields.")
        rid, name, pattern, validator = (
            rule[k] for k in ("id", "name", "pattern", "validator")
        )
        if (
            not name.strip()
            or len(name) > 60
            or rid in ids
            or name.casefold() in names
            or pattern in patterns
        ):
            raise ValueError("Rule names, patterns and IDs must be unique.")
        if rid in BASE:
            if rule != BASE[rid]:
                raise ValueError("Built-in rule definitions are fixed.")
        else:
            if (
                not re.fullmatch(
                    r"custom-[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", rid
                )
                or validator != "format"
            ):
                raise ValueError("Invalid custom rule ID or validator.")
            if not re.fullmatch(r"[ -~]{1,256}", pattern):
                raise ValueError(
                    "Patterns must contain 1–256 printable ASCII characters."
                )
            position = 0
            while position < len(pattern):
                atom = ATOM.match(pattern, position)
                if not atom:
                    raise ValueError("Unsupported regex syntax.")
                position = atom.end()
            try:
                if re.compile(pattern.replace(r"\b", ""), re.ASCII).search(""):
                    raise ValueError("A rule must consume at least one character.")
            except re.error as error:
                raise ValueError("Invalid regex pattern.") from error
        ids.add(rid)
        names.add(name.casefold())
        patterns.add(pattern)


def confirmed(value, kind):
    if kind in ("format", "pan_entity"):
        return True
    digits = [int(n) for n in reversed(value) if n.isascii() and n.isdigit()]
    if kind == "luhn":
        return (
            sum(
                n if i % 2 == 0 else (n * 2 if n < 5 else n * 2 - 9)
                for i, n in enumerate(digits)
            )
            % 10
            == 0
        )
    checksum = 0
    for index, digit in enumerate(digits):
        checksum = int(D[checksum][int(P[index % 8][digit])])
    return checksum == 0


def extract(name, data):
    suffix = Path(name).suffix.lower()
    if suffix == ".txt":
        return [("text", data.decode("utf-8-sig"))], False
    if suffix == ".csv":
        records = csv.reader(
            io.StringIO(data.decode("utf-8-sig"), newline=""), strict=True
        )
        return [
            (f"row {i}, field {j}", field)
            for i, row in enumerate(records, 1)
            for j, field in enumerate(row, 1)
        ], False
    if suffix == ".json":

        def walk(value, depth=0):
            if depth > 40:
                raise ValueError("JSON nesting limit")
            if isinstance(value, dict):
                for element in value.values():
                    yield from walk(element, depth + 1)
            elif isinstance(value, list):
                for element in value:
                    yield from walk(element, depth + 1)
            elif type(value) in (str, int, float):
                yield str(value)

        return [
            (f"value {i}", value)
            for i, value in enumerate(walk(json.loads(data.decode("utf-8-sig"))), 1)
        ], False
    if suffix == ".pdf":
        from pypdf import PdfReader

        pdf = PdfReader(io.BytesIO(data))
        if len(pdf.pages) > 500:
            raise ValueError("Page limit")
        pages = [
            (f"page {i}", page.extract_text() or "")
            for i, page in enumerate(pdf.pages, 1)
        ]
        return pages, not pages or any(not text.strip() for _, text in pages)
    if suffix == ".docx":
        from docx import Document

        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            parts = archive.infolist()
            if len(parts) > 2000 or sum(p.file_size for p in parts) > 40 * 1024 * 1024:
                raise ValueError("DOCX expansion limit")
        doc = Document(io.BytesIO(data))
        from docx.oxml.ns import qn

        paragraphs = [
            "".join(text.text or "" for text in node.iter(qn("w:t")))
            for node in doc.element.body.iter(qn("w:p"))
        ]
        return [(f"paragraph {i}", text) for i, text in enumerate(paragraphs, 1)], False
    return [], True


def analyze(units, rules, analyzer=None):
    compiled = [(rule, regex.compile(rule["pattern"], regex.ASCII)) for rule in rules]
    findings = []
    total = sum(len(text) for _, text in units)
    if total > 40 * 1024 * 1024:
        raise ValueError("Text extraction limit")
    for location, text in units:
        for rule, pattern in compiled:
            for match in pattern.finditer(text, timeout=0.1):
                if confirmed(match.group(), rule["validator"]):
                    findings.append(
                        dict(
                            rule=rule["id"],
                            reason=rule["validator"],
                            location=location,
                            start=match.start(),
                            end=match.end(),
                        )
                    )
        if analyzer and text.strip():
            for hit in analyzer.analyze(
                text=text,
                entities=["PERSON", "EMAIL_ADDRESS", "PHONE_NUMBER"],
                language="en",
                score_threshold=0.60,
            ):
                findings.append(
                    dict(
                        rule=hit.entity_type,
                        reason="presidio",
                        location=location,
                        start=hit.start,
                        end=hit.end,
                        confidence=hit.score,
                    )
                )
        if len(findings) > 10000:
            raise ValueError("Finding limit")
    return findings


def load_analyzer():
    if os.environ.get("DLP_PRESIDIO") != "1":
        return None
    from presidio_analyzer import AnalyzerEngine
    from presidio_analyzer.nlp_engine import NlpEngineProvider

    engine = NlpEngineProvider(
        nlp_configuration={
            "nlp_engine_name": "spacy",
            "models": [{"lang_code": "en", "model_name": "en_core_web_sm"}],
        }
    ).create_engine()
    return AnalyzerEngine(nlp_engine=engine)
