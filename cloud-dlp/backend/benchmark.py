"""Repeatable file-level regression benchmark using synthetic TXT cases."""

import json
from time import perf_counter

from .corpus import encode
from .detection import BUILTINS, analyze, extract

CASES = (
    ("card spaces", "Card 4111 1111 1111 1111", "card"),
    ("card compact", "Card 4111111111111111", "card"),
    ("card hyphens", "Card 4111-1111-1111-1111", "card"),
    ("PAN format", "Tax reference ABCPA1234A", "pan"),
    ("AWS format", "Example AKIA" + "0" * 16, "aws"),
    ("GitHub format", "Example ghp_" + "0" * 36, "github"),
    ("wrong card checksum", "Card 4111 1111 1111 1112", None),
    ("short number", "Ticket 12345678", None),
    ("short AWS key", "Example AKIA0000", None),
    ("PAN typo", "Tax reference ABCZA1234A", None),
    ("plain note", "Shipping labels moved to the north warehouse.", None),
    ("Aadhaar", "2345 6789 0124", "aadhaar"),
    ("Aadhaar checksum", "2345 6789 0125", None),
    ("empty", "", None),
)


def evaluate(cases=CASES):
    start = perf_counter()
    counts = dict(true_positive=0, false_positive=0, true_negative=0, false_negative=0)
    mismatches = []
    fixtures = [
        (fmt, name, context + sample, rule)
        for fmt in ("txt", "csv", "json", "pdf", "docx")
        for name, sample, rule in cases
        for context in ("", "Reviewed record: ")
    ]
    for fmt, name, sample, expected_rule in fixtures:
        units, _ = extract("fixture." + fmt, encode(fmt, sample))
        rules = {finding["rule"] for finding in analyze(units, BUILTINS)}
        expected = {expected_rule} if expected_rule else set()
        if rules != expected:
            mismatches.append(fmt + "/" + name)
        outcome = (
            ("true_positive" if rules else "false_negative")
            if expected
            else ("false_positive" if rules else "true_negative")
        )
        counts[outcome] += 1

    tp, fp, tn, fn = (counts[key] for key in counts)
    return dict(
        cases=len(fixtures),
        **counts,
        precision=tp / (tp + fp) if tp + fp else None,
        recall=tp / (tp + fn) if tp + fn else None,
        false_positive_rate=fp / (fp + tn) if fp + tn else None,
        detector_mismatches=mismatches,
        elapsed_ms=round((perf_counter() - start) * 1000, 2),
    )


if __name__ == "__main__":
    result = evaluate()
    print(json.dumps(result, indent=2))
    raise SystemExit(bool(result["detector_mismatches"]))
