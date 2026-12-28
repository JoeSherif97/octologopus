"""Command-line interface for octologopus."""

import argparse
import json
import sys
from pathlib import Path

from octologopus import __version__
from octologopus.detector import detect
from octologopus.manifest import ManifestError
from octologopus.result import Result
from octologopus.sampler import sample_file
from octologopus.signatures import SignatureError, load_signatures

SIGNATURE_DIR = Path(__file__).parent / "signatures"

EXIT_OK = 0
EXIT_FILE = 1
EXIT_USAGE = 2
EXIT_SIGNATURES = 3


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="octologopus",
        description="Identify the family, product and record type of a log file.",
    )
    parser.add_argument(
        "--version", action="version", version=f"%(prog)s {__version__}"
    )
    parser.add_argument("--json", action="store_true", help="print the result as JSON")
    parser.add_argument(
        "-v", "--verbose", action="store_true",
        help="also print the evidence and the checks that did not match",
    )
    parser.add_argument("path", nargs="?", help="log file to identify")
    return parser


def format_text(result: Result, path: Path, verbose: bool) -> list:
    lines = [
        f"family={result.family} product={result.product} record={result.record} "
        f"confidence={result.confidence:.2f} file={path}"
    ]
    for warning in result.warnings:
        lines.append(f"warning: {warning}")
    if verbose:
        for item in result.evidence:
            lines.append(f"  evidence: {item}")
        for item in result.missing:
            lines.append(f"  missing: {item}")
    return lines


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.path is None:
        parser.print_usage(sys.stderr)
        parser.exit(EXIT_USAGE, "octologopus: error: a log file path is required\n")

    path = Path(args.path)
    if not path.is_file():
        print(f"octologopus: error: not a file: {path}", file=sys.stderr)
        return EXIT_FILE

    try:
        sample = sample_file(path)
    except OSError as exc:
        print(f"octologopus: error: cannot read {path}: {exc}", file=sys.stderr)
        return EXIT_FILE

    try:
        signatures = load_signatures(SIGNATURE_DIR)
    except (SignatureError, ManifestError) as exc:
        print(f"octologopus: error: {exc}", file=sys.stderr)
        return EXIT_SIGNATURES

    result = detect(signatures, sample.windows, warnings=sample.warnings)

    if args.json:
        data = result.to_dict()
        data["file"] = str(path)
        print(json.dumps(data, indent=2))
    else:
        for line in format_text(result, path, args.verbose):
            print(line)
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())