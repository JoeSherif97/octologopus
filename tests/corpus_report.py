"""Print the corpus report: per-label counts, then every wrong or missed sample.

Run from the project folder:  python tests\corpus_report.py
Exit code 0 when there are no confident wrong answers, 1 otherwise.
"""

import sys

import corpus_harness as ch


def main() -> int:
    if not ch.discover():
        print(f"no corpus files found under {ch.CORPUS_ROOT}")
        print("place labeled samples in label folders (see tests\\corpus\\SOURCES.md)")
        return 1

    cases = ch.evaluate_all()
    print(ch.format_report(cases))

    wrong = [c for c in cases if c.confident_wrong]
    missed = [c for c in cases if c.missed]
    for c in wrong:
        print(f"WRONG  {c.path}: expected {c.expected_family}, got {c.family} ({c.confidence:.2f})")
    for c in missed:
        print(f"MISSED {c.path}: expected {c.expected_family}, got unknown")
    return 1 if wrong else 0


if __name__ == "__main__":
    sys.exit(main())