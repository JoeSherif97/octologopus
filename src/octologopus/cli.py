"""Command-line interface for octologopus."""

import argparse
import sys
from pathlib import Path

from octologopus import __version__


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="octologopus",
        description="Identify the family, product and record type of a log file.",
    )
    parser.add_argument(
        "--version", action="version", version=f"%(prog)s {__version__}"
    )
    parser.add_argument("path", nargs="?", help="log file to identify")
    return parser


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.path is None:
        parser.print_usage(sys.stderr)
        parser.exit(2, "octologopus: error: a log file path is required\n")

    path = Path(args.path)
    if not path.is_file():
        print(f"octologopus: error: not a file: {path}", file=sys.stderr)
        return 1

    # Placeholder until the detector exists (T6 onward).
    print(f"family=unknown product=unknown record=unknown confidence=0.0 file={path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())