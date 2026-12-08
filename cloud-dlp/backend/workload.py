"""Measure extractor and structured-detector throughput on a reproducible mixed corpus."""

import argparse
import json
import resource
import sys
from time import perf_counter
from .corpus import encode
from .detection import BUILTINS, analyze, extract


def measure(target):
    sample = "Inventory reviewed. " * 48
    fixtures = [
        (fmt, encode(fmt, sample * 32 if fmt in ("txt", "json") else sample))
        for fmt in ("txt", "csv", "json", "pdf", "docx")
    ]
    processed = objects = 0
    start = perf_counter()
    while processed < target:
        fmt, data = fixtures[objects % len(fixtures)]
        units, partial = extract("data." + fmt, data)
        if partial or analyze(units, BUILTINS):
            raise RuntimeError("Unexpected baseline fixture result")
        objects += 1
        processed += len(data)
    elapsed = perf_counter() - start
    rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    return dict(
        objects=objects,
        bytes=processed,
        seconds=elapsed,
        mib_per_second=processed / (2**20 * elapsed),
        peak_rss_mib=rss / (2**20 if sys.platform == "darwin" else 1024),
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--mib", type=int, default=1024)
    args = parser.parse_args()
    if args.mib < 1:
        parser.error("--mib must be positive")
    print(json.dumps(measure(args.mib * 2**20), indent=2))
